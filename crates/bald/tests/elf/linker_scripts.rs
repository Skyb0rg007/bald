#![cfg(not(windows))]

//! ELF end-to-end tests: linker scripts.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_harness::{
    assert_success, driver, readelf_ok, write_file, x86_64_host,
};
use bald_test_support_elf::elf_metadata::note_segments;
use bald_test_support_elf::elf_script::{
    FIRMWARE_FIXTURE, FIRMWARE_SCRIPT, SCRIPT_FIXTURE, SCRIPT_TEXT, load_segments, section_table,
    symbol_value, system_ld, verify_emitted_relocs,
};
use bald_test_support_lld::{Flavor, reference_lld};
use std::{path::Path, process::Command};

/// How [`SCRIPT_FIXTURE`] is compiled.
const FIXTURE_FLAGS: &[&str] = &[
    "-O2",
    "-ffunction-sections",
    "-fdata-sections",
    "-fno-pic",
    "-fno-asynchronous-unwind-tables",
];

type Section = (String, u64, u64);

/// The `name` row of a section table.
fn find<'a>(secs: &'a [Section], name: &str) -> &'a Section {
    secs.iter()
        .find(|s| s.0 == name)
        .unwrap_or_else(|| panic!("no {name}:\n{secs:?}"))
}

/// `ld <args> -o <out> -T <script> <input>`, which must succeed.
fn gnu_ld(ld: &str, args: &[&str], out: &Path, script: &Path, input: &Path) {
    output_ok(
        Command::new(ld)
            .args(args)
            .arg("-o")
            .arg(out)
            .arg("-T")
            .arg(script)
            .arg(input),
        "GNU ld",
    );
}

/// Link `t`'s objects with bald run as `ld.lld`, which must succeed.
fn link_as_ld_lld(t: &TestDir, args: &[&str]) -> std::path::PathBuf {
    let ld_lld = t.path("ld.lld");
    if !ld_lld.exists() {
        bald_test_support_base::fs::make_file_link(
            bald_test_support_base::bald_executable(),
            &ld_lld,
        )
        .unwrap();
    }
    let exe = t.path("out");
    output_ok(
        Command::new(&ld_lld)
            .arg("-o")
            .arg(&exe)
            .args(args)
            .args(&t.objects),
        "bald as ld.lld",
    );
    exe
}

/// The sections with both an address and a size.
fn allocated(exe: &Path) -> Vec<Section> {
    section_table(exe)
        .into_iter()
        .filter(|s| s.1 != 0 && s.2 != 0)
        .collect()
}

#[test]
fn linker_script_sections_place_order_and_define_the_image() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("prog.c", SCRIPT_FIXTURE, FIXTURE_FLAGS);
    let script = write_file(&t, "image.ld", SCRIPT_TEXT);
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    // The program checks the script's work from the inside: the table it
    // gathered sums to 5, the bounds symbols bracket it, .bss is real.
    let r = run(&exe);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&r.stdout), "script hello\n");

    let secs = section_table(&exe);
    // The script's addresses, exactly: .text just past the headers at 2 MiB,
    // then a page boundary before each of .rodata and .data.
    assert!(find(&secs, ".text").1 >= 0x200000 && find(&secs, ".text").1 < 0x201000);
    assert_eq!(find(&secs, ".rodata").1, 0x201000);
    assert_eq!(find(&secs, ".data").1, 0x202000);
    assert!(find(&secs, ".bss").1 >= find(&secs, ".data").1 + find(&secs, ".data").2);
    // Discarded by the script, present in the input.
    assert!(
        !secs
            .iter()
            .any(|s| s.0 == ".comment" || s.0.starts_with(".note")),
        "the script's /DISCARD/ list survived: {secs:?}"
    );
    // Symbols the script defines, including one from inside a section body.
    let ts = symbol_value(&exe, "table_start").expect("table_start");
    let te = symbol_value(&exe, "table_end").expect("table_end");
    assert_eq!(te - ts, 8, "the KEEP'd table should hold two ints");
    assert_eq!(ts % 64, 0, "`. = ALIGN(64)` inside the body should hold");
    assert!(
        ts >= find(&secs, ".rodata").1 && te <= find(&secs, ".rodata").1 + find(&secs, ".rodata").2
    );
    let end = symbol_value(&exe, "_end").expect("_end");
    assert_eq!(end % 16, 0);
    assert!(end >= find(&secs, ".bss").1 + find(&secs, ".bss").2);
}

#[test]
fn linker_script_layout_matches_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile("prog.c", SCRIPT_FIXTURE, FIXTURE_FLAGS);
    // Absolute addresses, so the comparison does not turn on SIZEOF_HEADERS
    // (the two linkers emit a different number of program headers).
    let script = write_file(
        &t,
        "image.ld",
        SCRIPT_TEXT.replace("0x200000 + SIZEOF_HEADERS", "0x200200"),
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    let want: Vec<_> = section_table(&theirs)
        .into_iter()
        .filter(|s| [".text", ".rodata", ".data", ".bss"].contains(&s.0.as_str()))
        .collect();
    let got: Vec<_> = section_table(&ours)
        .into_iter()
        .filter(|s| [".text", ".rodata", ".data", ".bss"].contains(&s.0.as_str()))
        .collect();
    assert_eq!(got, want, "section addresses and sizes differ from GNU ld");
    for sym in [
        "table_start",
        "table_end",
        "__bss_begin",
        "__bss_end",
        "_end",
    ] {
        assert_eq!(
            symbol_value(&ours, sym),
            symbol_value(&theirs, sym),
            "script symbol {sym} differs from GNU ld"
        );
    }
    // Both images run, and agree.
    assert_eq!(run(&ours).status.code(), run(&theirs).status.code());
    assert_eq!(run(&ours).status.code(), Some(0));
}

#[test]
fn linker_script_input_specs_order_across_files() {
    if !x86_64_host() {
        return;
    }
    // Two objects, each with both flavors of section. The script asks for
    // every `.text.zeta` first, so the LAST file's zeta must still precede
    // the FIRST file's alpha: input-spec order beats file order.
    let mut t = TestDir::new();
    for (n, tag) in [("a", "a"), ("b", "b")] {
        t.compile(
            &format!("{n}.s"),
            &format!(
                ".section .text.alpha,\"ax\"\n.globl alpha_{tag}\nalpha_{tag}: ret\n\
                 .section .text.zeta,\"ax\"\n.globl zeta_{tag}\nzeta_{tag}: ret\n"
            ),
            &[],
        );
    }
    t.compile(
        "start.s",
        ".globl _start\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let script = write_file(
        &t,
        "order.ld",
        "SECTIONS { . = 0x300000; .text : { *(.text.zeta) *(.text.alpha) *(.text) } }",
    );
    // Without ENTRY, a replacing script starts at `start`, else `.text`, as in ld.
    let exe = t.link_ok(&["-T", script.to_str().unwrap(), "-e", "_start"]);
    let v = |n: &str| symbol_value(&exe, n).unwrap_or_else(|| panic!("no {n}"));
    assert!(v("zeta_a") < v("zeta_b"), "same spec keeps file order");
    assert!(v("zeta_b") < v("alpha_a"), "spec order beats file order");
    assert!(v("alpha_a") < v("alpha_b"));
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn linker_script_keep_survives_gc_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("prog.c", SCRIPT_FIXTURE, FIXTURE_FLAGS);
    let kept = write_file(&t, "kept.ld", SCRIPT_TEXT);
    let dropped = write_file(
        &t,
        "dropped.ld",
        SCRIPT_TEXT.replace("KEEP(*(SORT_BY_NAME(.mytable)))", "*(.mytable)"),
    );

    let with_keep = t.link_ok(&["-T", kept.to_str().unwrap(), "--gc-sections"]);
    assert_eq!(
        run(&with_keep).status.code(),
        Some(0),
        "KEEP did not hold the table"
    );
    // Nothing references the table, so without KEEP it goes, and the
    // program notices.
    let without = t.link_ok(&["-T", dropped.to_str().unwrap(), "--gc-sections"]);
    assert_eq!(run(&without).status.code(), Some(1));
    // Either way the unreferenced function goes.
    assert!(!readelf_stdout(&["-sW"], &with_keep).contains("dead_function"));
}

#[test]
fn linker_script_entry_and_orphan_sections() {
    if !x86_64_host() {
        return;
    }
    // ENTRY() picks the entry point, and a section the script never mentions
    // still lands somewhere sensible — next to the sections it resembles,
    // inside a segment of its own permissions.
    let mut t = TestDir::new();
    t.compile(
        "e.s",
        // The stack note a compiler emits: without it GNU ld omits
        // PT_GNU_STACK (bald keeps a non-executable one), and the header
        // tables would differ in size.
        ".globl begin_here\nbegin_here:\n mov $3, %edi\n mov $60, %eax\n syscall\n\
         .section .orphan.ro,\"a\"\n.long 1\n\
         .section .orphan.rw,\"aw\"\n.long 2\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "e.ld",
        "ENTRY(begin_here)\nSECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n\
         .text : { *(.text) }\n  . = ALIGN(4096);\n  .rodata : { *(.rodata) }\n\
         . = ALIGN(4096);\n  .data : { *(.data) }\n}\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(
        run(&exe).status.code(),
        Some(3),
        "ENTRY() should pick the entry symbol"
    );
    let secs = section_table(&exe);
    // The read-only orphan joins the read-only run and the writable one the
    // writable run — not the other way round. Both are packed where the
    // script's location counter had reached, as GNU ld packs an orphan: the
    // script owns the addresses, so the linker inserts no pages of its own.
    assert!(find(&secs, ".text").1 < find(&secs, ".orphan.ro").1);
    assert!(find(&secs, ".orphan.ro").1 < find(&secs, ".orphan.rw").1);
    // The script's `.data` collected nothing, and ld drops such a section.
    assert!(secs.iter().all(|s| s.0 != ".data"), "{secs:?}");
    if let Some(ld) = system_ld() {
        let theirs = t.path("gnu.out");
        let out = Command::new(ld)
            .arg("-o")
            .arg(&theirs)
            .args(["-T", script.to_str().unwrap()])
            .args(&t.objects)
            .output()
            .unwrap();
        if out.status.success() {
            // Zero-size sections aside — ld drops the empty `.data` an
            // object carries, bald keeps it — every address must agree.
            assert_eq!(
                allocated(&exe),
                allocated(&theirs),
                "orphan placement differs from GNU ld"
            );
        }
    }
}

#[test]
fn linker_script_memory_regions_and_load_addresses() {
    if !x86_64_host() {
        return;
    }
    // Firmware's pattern: .data runs from RAM but is stored in ROM after
    // .text, where the startup code finds it through LOADADDR().
    let mut t = TestDir::new();
    let obj = t.compile("fw.s", FIRMWARE_FIXTURE, &[]);
    let script = write_file(&t, "fw.ld", FIRMWARE_SCRIPT);
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);

    let secs = section_table(&exe);
    assert_eq!(find(&secs, ".vectors").1, 0x08000000);
    assert_eq!(find(&secs, ".vectors").2, 16, "two LONGs and a QUAD");
    assert_eq!(find(&secs, ".text").1, 0x08000010);
    assert_eq!(find(&secs, ".data").1, 0x20000000, ".data runs from RAM");
    assert_eq!(find(&secs, ".bss").1, 0x20000008);
    // .bss is NOLOAD: address space, no file content.
    assert!(
        secs.iter().any(|s| s.0 == ".bss"),
        "the NOLOAD section should still exist"
    );
    // The RW segment's p_paddr is in flash, right after .rodata.
    let segs = load_segments(&exe);
    let rw = segs
        .iter()
        .find(|s| s.0 == 0x20000000)
        .expect("a segment starting at the RAM address");
    assert!(
        (0x08000000..0x08080000).contains(&rw.1),
        "the RAM segment should be LOADED from flash, got {:#x}",
        rw.1
    );
    // _data_load is that same address, and the data commands hold the
    // stack top and the entry point.
    assert_eq!(symbol_value(&exe, "_data_load"), Some(rw.1));
    assert_eq!(symbol_value(&exe, "_stack_top"), Some(0x20020000));
    assert_eq!(symbol_value(&exe, "_data_start"), Some(0x20000000));
    assert_eq!(symbol_value(&exe, "_data_end"), Some(0x20000008));

    let Some(ld) = system_ld() else {
        eprintln!("skipping the differential half: no system ld");
        return;
    };
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    let alloc_only = |e: &Path| -> Vec<(String, u64, u64)> {
        section_table(e).into_iter().filter(|s| s.1 != 0).collect()
    };
    assert_eq!(
        alloc_only(&exe),
        alloc_only(&theirs),
        "section tables differ"
    );
    assert_eq!(
        load_segments(&exe),
        load_segments(&theirs),
        "LOAD segments differ"
    );
    for sym in ["_data_load", "_stack_top", "_data_start", "_data_end"] {
        assert_eq!(
            symbol_value(&exe, sym),
            symbol_value(&theirs, sym),
            "{sym} differs"
        );
    }
    // What actually gets flashed: objcopy lays the image out by load
    // address, so this compares the bytes a programmer would burn.
    if Command::new("objcopy").arg("--version").output().is_ok() {
        let (a, b) = (t.path("ours.bin"), t.path("theirs.bin"));
        for (elf, bin) in [(&exe, &a), (&theirs, &b)] {
            assert!(
                Command::new("objcopy")
                    .args(["-O", "binary"])
                    .arg(elf)
                    .arg(bin)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert_eq!(
            std::fs::read(&a).unwrap(),
            std::fs::read(&b).unwrap(),
            "the flashed image differs from GNU ld's"
        );
    }
}

#[test]
fn linker_script_empty_orphan_keeps_its_file_offset_in_bounds() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "empty-orphan.c",
        "__attribute__((section(\".payload\"), used)) int payload = 42;\n\
         void _start(void) {}\n",
        &[
            "-fno-pic",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let script = write_file(
        &t,
        "empty-orphan.ld",
        "MEMORY {\n\
           flash (rx) : ORIGIN = 0x08000000, LENGTH = 64K\n\
           ram  (rw) : ORIGIN = 0x20000000, LENGTH = 32K\n\
         }\n\
         SECTIONS {\n\
           .text : { *(.text*) } > flash\n\
           .payload : { *(.payload) } > ram AT> flash\n\
         }\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);

    let data = readelf_ok(&["-SW"], &exe);
    let file_size = std::fs::metadata(&exe).unwrap().len();
    // The empty `.data` orphan has no header at all, as in ld; no header
    // left may point past the end of the file.
    assert!(
        !data
            .lines()
            .any(|line| line.split_whitespace().any(|field| field == ".data")),
        "the empty .data orphan should be stripped:\n{data}"
    );
    for line in data.lines().filter(|l| l.trim_start().starts_with('[')) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(name) = fields.iter().position(|field| field.starts_with('.')) else {
            continue;
        };
        let offset = u64::from_str_radix(fields[name + 3], 16).unwrap();
        assert!(
            offset <= file_size,
            "offset {offset:#x} past the end:\n{data}"
        );
    }
}

#[test]
fn linker_script_data_commands_and_fill_write_bytes() {
    if !x86_64_host() {
        return;
    }
    // A script contributes bytes of its own — vector tables are nothing but
    // data commands — and decides what padding is made of.
    let mut t = TestDir::new();
    t.compile(
        "d.s",
        ".section .a,\"a\"\n.byte 0xaa\n.section .b,\"a\"\n.byte 0xbb\n\
         .text\n.globl _start\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let script = write_file(
        &t,
        "d.ld",
        "SECTIONS {\n  . = 0x300000;\n  .out : {\n    BYTE(0x11)\n    LONG(0x22334455)\n\
         *(.a)\n    . = ALIGN(8);\n    QUAD(0x66778899aabbccdd)\n    SHORT(0x7788)\n\
         *(.b)\n  } =0x90\n  .text : { *(.text) }\n}\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let secs = section_table(&exe);
    let out_sec = secs.iter().find(|s| s.0 == ".out").expect(".out");
    // Read the section's bytes out of the file.
    let file = std::fs::read(&exe).unwrap();
    let off = readelf_stdout(&["-SW"], &exe)
        .lines()
        .find(|l| l.contains(".out "))
        .and_then(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let at = f.iter().position(|c| *c == ".out")?;
            u64::from_str_radix(f[at + 3], 16).ok()
        })
        .expect("the .out file offset");
    let body = &file[off as usize..(off + out_sec.2) as usize];
    // Little-endian values, no alignment of their own, the input sections
    // between them, and 0x90 where the ALIGN(8) left a hole.
    assert_eq!(&body[..6], &[0x11, 0x55, 0x44, 0x33, 0x22, 0xaa]);
    let quad = body.len() - 11;
    assert!(
        body[6..quad].iter().all(|&b| b == 0x90),
        "the fill pattern should cover the ALIGN hole: {body:02x?}"
    );
    assert_eq!(
        &body[quad..],
        &[
            0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x88, 0x77, 0xbb
        ]
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn linker_script_phdrs_declares_the_program_headers() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // With a PHDRS command the program header table is the script's, down to
    // the order and the flags.
    let mut t = TestDir::new();
    let obj = t.compile(
        "p.s",
        ".text\n.globl _start\n_start:\n mov $9, %edi\n mov $60, %eax\n syscall\n\
         .section .rodata\n.quad 1\n.data\n.quad 2\n",
        &[],
    );
    let script = write_file(
        &t,
        "p.ld",
        "ENTRY(_start)\nPHDRS {\n  text PT_LOAD FILEHDR PHDRS FLAGS(5);\n\
         data PT_LOAD FLAGS(6);\n  note PT_NOTE;\n  stack PT_GNU_STACK FLAGS(6);\n}\n\
         SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) } :text\n\
         .rodata : { *(.rodata) } :text\n  . = ALIGN(0x1000);\n\
         .data : { *(.data) } :data\n  .bss : { *(.bss) } :data\n}\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(run(&ours).status.code(), Some(9));
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    let headers = |exe: &Path| -> String {
        readelf_stdout(&["-lW"], exe)
            .lines()
            .skip_while(|l| !l.starts_with("Program Headers"))
            .take_while(|l| !l.contains("Section to Segment"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        headers(&ours),
        headers(&theirs),
        "program headers differ from GNU ld"
    );
}

/// A PHDRS LOAD holding NOBITS sections alone has nothing in the file, but
/// its offset must stay congruent to its address modulo the page: GNU ld
/// gives the lowest such offset, where 0 made the loader refuse the image
/// ("address/offset not page-aligned").
#[test]
fn a_phdrs_load_of_nobits_alone_keeps_its_offset_congruent() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "n.s",
        ".text\n.globl _start\n_start:\n mov $60, %eax\n syscall\n\
         .data\n.quad 2\n.bss\n.p2align 5\n.space 64\n",
        &[],
    );
    let script = write_file(
        &t,
        "n.ld",
        "ENTRY(_start)\nPHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; bss PT_LOAD; }\n\
         SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) } :text\n\
         . = ALIGN(0x1000);\n  .data : { *(.data) } :data\n\
         . = ALIGN(0x1000) + 0x10;\n  .bss : { *(.bss) } :bss\n}\n",
    );
    // The last LOAD, .bss's, as readelf prints it, offset included.
    let bss_load = |exe: &Path| -> String {
        readelf_stdout(&["-lW"], exe)
            .lines()
            .rfind(|l| l.trim_start().starts_with("LOAD"))
            .unwrap_or_default()
            .to_string()
    };
    for page in [&[][..], &["-z", "max-page-size=0x200000"][..]] {
        let mut args = page.to_vec();
        args.extend(["-T", script.to_str().unwrap()]);
        let ours = t.link_ok(&args);
        assert_eq!(run(&ours).status.code(), Some(0));
        let theirs = t.path("gnu.out");
        gnu_ld(ld, page, &theirs, &script, &obj);
        assert_eq!(bss_load(&ours), bss_load(&theirs), "{page:?}");
    }
}

/// A PHDRS LOAD whose lowest section is NOBITS (`.stack (NOLOAD)` ahead of
/// `.data`) starts in the file where that section sits, ld holding its
/// zeros there. bald started the LOAD at `.data`'s offset but at
/// `.stack`'s address, which the kernel refuses to map.
#[test]
fn a_phdrs_load_led_by_nobits_starts_at_its_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "n.s",
        ".text\n.globl _start\n_start:\n mov value(%rip), %edi\n mov $60, %eax\n syscall\n\
         .data\nvalue: .long 7\n.section .stack,\"aw\",@nobits\n.p2align 5\n.space 64\n",
        &[],
    );
    let script = write_file(
        &t,
        "n.ld",
        "ENTRY(_start)\nPHDRS { text PT_LOAD FILEHDR PHDRS; ram PT_LOAD; }\n\
         SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) } :text\n\
         . = 0x600000;\n  .stack (NOLOAD) : { *(.stack) } :ram\n\
         .data : { *(.data) } :ram\n  /DISCARD/ : { *(.note*) }\n}\n",
    );
    let layout = |exe: &Path| -> String {
        let text = readelf_stdout(&["-lSW"], exe);
        let loads = text.lines().filter(|l| l.contains("LOAD"));
        let sections = (text.lines()).filter(|l| l.contains(".stack ") || l.contains(".data "));
        loads.chain(sections).collect::<Vec<_>>().join("\n")
    };
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(run(&ours).status.code(), Some(7));
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(layout(&ours), layout(&theirs));
}

/// The LOADs as readelf prints them, offsets included.
fn loads(exe: &Path) -> Vec<String> {
    readelf_stdout(&["-lW"], exe)
        .lines()
        .filter(|l| l.trim_start().starts_with("LOAD"))
        .map(str::to_string)
        .collect()
}

/// A NOLOAD section with no `:phdr` of its own joins no PHDRS segment, as
/// in ld (`lang_record_phdrs`), so no loader clears a `.noinit` area by the
/// segment's p_memsz. bald put it in the previous section's LOAD.
#[test]
fn an_unassigned_noload_section_joins_no_phdrs_load() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "n.s",
        ".text\n.globl _start\n_start:\n mov value(%rip), %edi\n mov $60, %eax\n syscall\n\
         .data\nvalue: .long 7\n.section .noinit,\"aw\",@nobits\n.p2align 4\n.space 0x2000\n",
        &[],
    );
    let script = write_file(
        &t,
        "n.ld",
        "ENTRY(_start)\nPHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; }\n\
         SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) } :text\n\
         . = 0x600000;\n  .data : { *(.data) } :data\n  .noinit (NOLOAD) : { *(.noinit) }\n\
         /DISCARD/ : { *(.note*) }\n}\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(run(&ours).status.code(), Some(7));
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(loads(&ours), loads(&theirs));
}

/// A FILEHDR PHDRS LOAD holding only NOBITS sections puts the headers on
/// the page below them, as ld does. bald mapped the headers over the start
/// of the NOBITS section, which then read as the ELF header, not zeros.
#[test]
fn a_header_load_of_nobits_alone_puts_the_headers_below_it() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "n.s",
        ".text\n.globl _start\n_start:\n movzbl area(%rip), %edi\n mov $60, %eax\n syscall\n\
         .section .area,\"aw\",@nobits\n.p2align 4\narea: .space 0x2000\n",
        &[],
    );
    let script = write_file(
        &t,
        "n.ld",
        "ENTRY(_start)\nPHDRS { headers PT_LOAD FILEHDR PHDRS; text PT_LOAD; }\n\
         SECTIONS {\n  . = 0x500000;\n  .area (NOLOAD) : { *(.area) } :headers\n\
         . = 0x600000;\n  .text : { *(.text) } :text\n  /DISCARD/ : { *(.note*) }\n}\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(run(&ours).status.code(), Some(0));
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(loads(&ours), loads(&theirs));
}

/// A PHDRS LOAD that ends up with no sections has address 0 and ld.bfd's
/// offset: the end of an earlier LOAD that maps the headers (here the one
/// before it), or of the headers themselves. glibc's loader refuses such a library
/// ("ELF load command address/offset not page-aligned") from bald as from
/// ld.bfd; ld.lld drops the empty LOAD instead.
#[test]
fn an_empty_phdrs_load_takes_gnu_lds_running_offset() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "e.s",
        ".text\n.globl f\nf:\n mov $7, %eax\n ret\n.data\n.quad 2\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let body = "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) } :text\n\
                . = ALIGN(0x1000) + 0x123;\n  .data : { *(.data) } :data\n\
                .dynamic : { *(.dynamic) } :data :dyn\n}\n";
    // Offset, address, file and memory size of each LOAD, in table order.
    let loads = |so: &Path| -> Vec<[u64; 4]> {
        readelf_stdout(&["-lW"], so)
            .lines()
            .filter(|l| l.trim_start().starts_with("LOAD"))
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                [1, 2, 4, 5].map(|i| u64::from_str_radix(&f[i][2..], 16).unwrap())
            })
            .collect()
    };
    // The empty LOAD, and the offset the rule gives it.
    let check = |so: &Path, empty: usize, linker: &str| {
        let loads = loads(so);
        let header = readelf_stdout(&["-hW"], so);
        let field = |name: &str| -> u64 {
            (header.lines())
                .find_map(|l| l.trim().strip_prefix(name))
                .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
                .unwrap()
        };
        // The end of the ELF header and program header table.
        let headers_end =
            field("Start of program headers:") + 56 * field("Number of program headers:");
        let expected = match empty {
            0 => headers_end,
            _ => loads[empty - 1][0] + loads[empty - 1][2],
        };
        assert_eq!(loads[empty], [expected, 0, 0, 0], "{linker}: {loads:x?}");
    };
    for (empty, phdrs) in [
        (
            0,
            "PHDRS { empty PT_LOAD; text PT_LOAD; data PT_LOAD; dyn PT_DYNAMIC; stack PT_GNU_STACK FLAGS(6); }",
        ),
        (
            1,
            "PHDRS { text PT_LOAD FILEHDR PHDRS; empty PT_LOAD; data PT_LOAD; dyn PT_DYNAMIC; stack PT_GNU_STACK FLAGS(6); }",
        ),
    ] {
        let script = write_file(&t, "e.ld", format!("{phdrs}\n{body}"));
        let so = t.link_ok(&["-shared", "-T", script.to_str().unwrap()]);
        check(&so, empty, "bald");
        if let Some(ld) = system_ld() {
            let theirs = t.path("gnu.so");
            output_ok(
                Command::new(ld)
                    .args(["-shared", "-o"])
                    .arg(&theirs)
                    .arg("-T")
                    .arg(&script)
                    .arg(&obj),
                "GNU ld",
            );
            check(&theirs, empty, "GNU ld");
        }
    }
}

#[test]
fn linker_script_handles_gnu_lds_own_default_script() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to take the default script from");
        return;
    };
    // The script `ld --verbose` prints: SEGMENT_START, DATA_SEGMENT_*,
    // ONLY_IF_RO, EXCLUDE_FILE, SORT_BY_INIT_PRIORITY, PROVIDE_HIDDEN, ...
    let out = Command::new(ld).arg("--verbose").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // The script sits between two rules of `=` characters.
    let parts: Vec<&str> = text
        .split("==================================================")
        .collect();
    let Some(script_text) = parts.get(1) else {
        eprintln!("skipping: could not find the default script in `ld --verbose`");
        return;
    };
    let t = TestDir::new();
    let script = write_file(&t, "default.ld", script_text);
    let src = write_file(
        &t,
        "h.c",
        "#include <stdio.h>\nint main(void){ printf(\"ok\\n\"); return 3; }\n",
    );
    let exe = t.path("h.out");
    let build = driver(&t, "gcc")
        .args(["-no-pie", "-O1", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg(format!("-Wl,-T,{}", script.display()))
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "linking with ld's own script failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let r = run(&exe);
    assert_eq!(
        r.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&r.stdout), "ok\n");
    // The script's DATA_SEGMENT_RELRO_END is what a PT_GNU_RELRO comes from,
    // and its region has to end on a page boundary or the loader would make
    // the wrong pages read-only.
    let phdrs = readelf_stdout(&["-lW"], &exe);
    let relro = phdrs
        .lines()
        .find(|l| l.contains("GNU_RELRO"))
        .expect("a PT_GNU_RELRO built from the script's DATA_SEGMENT_RELRO_END");
    let f: Vec<&str> = relro.split_whitespace().collect();
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    assert_eq!(
        (hex(f[2]) + hex(f[5])) % 4096,
        0,
        "the RELRO region must end on a page: {relro}"
    );
}

/// GNU ld's default script for each kind of output, given back to it with
/// `-T`, links a program that runs: the PIE script's
/// `__executable_start = SEGMENT_START(...)` is relocated, the static one's
/// `.rela.iplt` lands between `__rela_iplt_start` and `__rela_iplt_end` (the
/// IFUNCs glibc resolves before `main`), `-z now`'s `.got : { *(.got.plt)
/// ... *(.got) }` keeps the GOT's slots apart, and DATA_SEGMENT_ALIGN
/// settles where the RELRO region's alignment would otherwise make it
/// creep a few bytes a pass until it spilled onto the next page.
#[test]
fn gnu_lds_default_scripts_for_every_output_kind_link_programs_that_run() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to take the default scripts from");
        return;
    };
    let t = TestDir::new();
    let src = write_file(
        &t,
        "p.c",
        "#include <stdio.h>\n#include <string.h>\n\
         extern char __executable_start[];\nchar *start = __executable_start;\n\
         __thread int tv = 2;\nstatic int ctor;\n\
         __attribute__((constructor)) static void c(void) { ctor = 1; }\n\
         int main(int argc, char **argv) {\n\
         printf(\"ok %d %d %d %d\\n\", tv, ctor, strlen(argv[0]) > 0,\n\
         start == __executable_start);\n  return 3;\n}\n",
    );
    let script = |name: &str, mode: &[&str]| {
        let out = Command::new(ld)
            .args(mode)
            .arg("--verbose")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let script = text
            .split("==================================================")
            .nth(1)?;
        Some(write_file(&t, name, script))
    };
    let static_glibc = glibc_static_available();
    for (name, mode, flags) in [
        ("pie", &["-pie"][..], &["-pie"][..]),
        ("pie-now", &["-pie", "-z", "now"], &["-pie", "-Wl,-z,now"]),
        (
            "now",
            &["-z", "relro", "-z", "now"],
            &["-no-pie", "-Wl,-z,relro,-z,now"],
        ),
        ("static", &["-static"], &["-static"]),
        ("static-pie", &["-pie"], &["-static-pie"]),
    ] {
        if flags[0].starts_with("-static") && !static_glibc {
            continue;
        }
        let Some(script) = script(&format!("{name}.ld"), mode) else {
            eprintln!("skipping: could not find the default script in `ld --verbose`");
            return;
        };
        let exe = t.path(name);
        let build = driver(&t, "gcc")
            .args(flags)
            .args(["-O1", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg(format!("-Wl,-T,{}", script.display()))
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let r = run(&exe);
        assert_eq!(r.status.code(), Some(3), "{name}: {r:?}");
        assert_eq!(String::from_utf8_lossy(&r.stdout), "ok 2 1 1 1\n", "{name}");
    }
}

/// `TARGET(binary)` reads the files the script's INPUT and GROUP name after
/// it as data, as `-b binary` does (an ELF name switches back), and
/// `CREATE_OBJECT_SYMBOLS` places nothing, as in GNU ld's ELF output.
#[test]
fn target_binary_and_create_object_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".globl _start\n_start: ret\n", &[]);
    std::fs::write(t.path("blob.bin"), b"payload!").unwrap();
    let script = write_file(
        &t,
        "tb.ld",
        format!(
            "TARGET(binary)\nINPUT({})\nTARGET(elf64-x86-64)\n\
             SECTIONS {{ . = 0x400000; .text : {{ CREATE_OBJECT_SYMBOLS *(.text) }} \
             .data : {{ *(.data) }} }}\n",
            t.path("blob.bin").display()
        ),
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let stem: String = (t.path("blob.bin").to_string_lossy().chars())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let start = symbol_value(&exe, &format!("_binary_{stem}_start")).unwrap();
    assert_eq!(
        symbol_value(&exe, &format!("_binary_{stem}_end")),
        Some(start + 8)
    );
}

#[test]
fn linker_script_errors_name_what_they_cannot_do() {
    let t = TestDir::new();
    let obj = t.path("none.o");
    // Parse-time refusals: the script never reaches the linker at all, so
    // these need no input file.
    for (script, needle) in [
        (
            "SECTIONS { .t : { *(.text) } } INCLUDE \"other.ld\";",
            "INCLUDE",
        ),
        ("OVERLAY 0x100 : { .a { *(.a) } }", "SECTIONS"),
        ("REGION_ALIAS(\"a\", \"b\")", "no memory region"),
        ("SECTIONS { .t : { *(.text) }", "unterminated"),
        ("MEMORY { r : ORIGIN = 0 }", "LENGTH"),
        (
            "MEMORY { r (rz) : ORIGIN = 0, LENGTH = 1K }",
            "unknown MEMORY attribute `z`",
        ),
        ("SECTIONS { . = DATA_SEGMENT_ALIGN(1); }", "expected `,`"),
        ("frobnicate { }", "unknown script command"),
    ] {
        let path = write_file(&t, "bad.ld", script);
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-o", "/dev/null", "-T"])
            .arg(&path)
            .arg(&obj)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "`{script}` should be rejected");
        assert!(
            err.contains(needle),
            "`{script}`\nwanted `{needle}`, got: {err}"
        );
    }
}

#[test]
fn linker_script_layout_errors_name_the_script_construct() {
    if !x86_64_host() {
        return;
    }
    // Refusals that only a real layout can discover: a program header the
    // script never declared, and an INSERT script trying to place a section
    // itself.
    let mut t = TestDir::new();
    t.compile(
        "e.s",
        ".text\n.globl _start\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    // An undeclared region is only a warning, as in GNU ld 2.44.
    let path = write_file(&t, "warn.ld", "SECTIONS { .t : { *(.text) } > nosuch }");
    let (_, out) = t.link(&["-T", path.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("memory region `nosuch` not declared"), "{err}");
    for (script, needle) in [
        (
            "MEMORY { flash : ORIGIN = missing, LENGTH = 1K }\n\
             SECTIONS { .text : { *(.text) } > flash }",
            "memory region `flash` ORIGIN",
        ),
        (
            "MEMORY { flash : ORIGIN = 0x10000, LENGTH = missing }\n\
             SECTIONS { .text : { *(.text) } > flash }",
            "memory region `flash` LENGTH",
        ),
        (
            "MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 64K }\n\
             SECTIONS { .text : { *(.text) } .data : { LONG(1) } }",
            "no memory region specified for loadable section `.data`",
        ),
        ("SECTIONS { .t : { *(.text) } :nosuchphdr }", "nosuchphdr"),
        (
            "SECTIONS { .extra 0x50000 : { *(.text) } } INSERT AFTER .data;",
            "INSERT",
        ),
    ] {
        let path = write_file(&t, "bad.ld", script);
        let (_, out) = t.link(&["-T", path.to_str().unwrap()]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "`{script}` should be rejected");
        assert!(
            err.contains(needle),
            "`{script}`\nwanted `{needle}`, got: {err}"
        );
    }
}

#[test]
fn memory_attributes_place_unassigned_output_sections() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "regions.s",
        ".text\n.globl _start\n_start:\n ret\n\
         .section .rodata,\"a\"\n.quad 0x1111\n\
         .data\n.quad 0x2222\n\
         .bss\n.zero 32\n",
        &[],
    );
    let script = write_file(
        &t,
        "regions.ld",
        "MEMORY {
           rom (rx)  : ORIGIN = 0x10000, LENGTH = 64K
           ram (w!x) : ORIGIN = 0x30000, LENGTH = 64K
         }
         SECTIONS { .text : { *(.text) } }
        ",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let sections = section_table(&exe);
    let address = |name: &str| {
        sections
            .iter()
            .find(|section| section.0 == name)
            .unwrap_or_else(|| panic!("missing {name}: {sections:?}"))
            .1
    };
    assert!((0x10000..0x20000).contains(&address(".text")));
    assert!((0x10000..0x20000).contains(&address(".rodata")));
    assert!((0x30000..0x40000).contains(&address(".data")));
    assert!((0x30000..0x40000).contains(&address(".bss")));

    if let Some(ld) = system_ld() {
        let reference = t.path("regions-gnu");
        gnu_ld(ld, &[], &reference, &script, &object);
        let reference_sections = section_table(&reference);
        for name in [".text", ".rodata", ".data", ".bss"] {
            let expected = reference_sections
                .iter()
                .find(|section| section.0 == name)
                .unwrap_or_else(|| panic!("GNU ld omitted {name}: {reference_sections:?}"))
                .1;
            assert_eq!(address(name), expected, "{name} MEMORY placement");
        }
    }
}

#[test]
fn linker_script_include_and_sorting() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // INCLUDE splices another file in where it stands, and the SORT families
    // order what a spec matched: by constructor priority (a NUMBER, so
    // `.init_array.5` precedes `.init_array.10`) and by alignment.
    let mut t = TestDir::new();
    let obj = t.compile(
        "s.s",
        ".section .init_array.5,\"aw\",@init_array\n.quad 5\n\
         .section .init_array.10,\"aw\",@init_array\n.quad 10\n\
         .section .init_array.100,\"aw\",@init_array\n.quad 100\n\
         .section .p1,\"a\"\n.balign 1\n.byte 0x11\n\
         .section .p2,\"a\"\n.balign 64\n.byte 0x22\n\
         .section .p3,\"a\"\n.balign 8\n.byte 0x33\n\
         .text\n.globl _start\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    std::fs::write(
        t.path("part.ld"),
        "  .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) }\n\
         .packed : { *(SORT_BY_ALIGNMENT(.p*)) }\n",
    )
    .unwrap();
    let script = write_file(
        &t,
        "main.ld",
        "SECTIONS {\n  . = 0x300000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         . = ALIGN(256);\n  INCLUDE part.ld\n}\n",
    );
    // GNU ld and bald look for an INCLUDEd file in the working directory and
    // the -L path, not next to the including script.
    let dir = t.path(".");
    let ours = t.link_ok(&["-L", dir.to_str().unwrap(), "-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &["-L", dir.to_str().unwrap()], &theirs, &script, &obj);
    // The bytes are the check: constructor priorities in numeric order, and
    // the most strictly aligned input first.

    for section in [".init_array", ".packed"] {
        assert_eq!(
            contents(&ours, section),
            contents(&theirs, section),
            "{section} contents differ from GNU ld"
        );
    }
    assert_eq!(run(&ours).status.code(), Some(0));
}

#[test]
fn linker_script_overlays_share_an_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // An OVERLAY runs two sections at one address and stores them at two,
    // with `__load_start_*`/`__load_stop_*` for the code that swaps them in.
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".section .ov0,\"ax\"\n.globl f0\nf0: .quad 0x1111\n.quad 0x2222\n\
         .section .ov1,\"ax\"\n.globl f1\nf1: .quad 0x3333\n\
         .text\n.globl _start\n_start:\n lea __load_start_over0(%rip), %rax\n\
         lea __load_stop_over1(%rip), %rbx\n ret\n",
        &[],
    );
    let script = write_file(
        &t,
        "o.ld",
        "MEMORY { flash : ORIGIN = 0x08000000, LENGTH = 512K\n\
         ram : ORIGIN = 0x20000000, LENGTH = 128K }\n\
         REGION_ALIAS(\"CODE\", \"flash\");\n\
         SECTIONS {\n  .text : { *(.text) } > CODE\n\
         OVERLAY 0x20001000 : AT ( 0x08010000 )\n  {\n    .over0 { *(.ov0) }\n\
         .over1 { *(.ov1) }\n  }\n  _after = .;\n}\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);

    let secs = section_table(&ours);
    assert_eq!(find(&secs, ".over0").1, 0x20001000);
    assert_eq!(
        find(&secs, ".over1").1,
        0x20001000,
        "both members run at one address"
    );
    assert_eq!(
        symbol_value(&ours, "_after"),
        Some(0x20001010),
        "past the longest"
    );
    // Stored one after the other, and the copy symbols say where.
    assert_eq!(symbol_value(&ours, "__load_start_over0"), Some(0x08010000));
    assert_eq!(symbol_value(&ours, "__load_stop_over1"), Some(0x08010018));
    assert_eq!(allocated(&ours), allocated(&theirs));
    assert_eq!(
        load_segments(&ours),
        load_segments(&theirs),
        "LOAD segments differ"
    );
    for sym in ["_after", "__load_start_over0", "__load_stop_over1"] {
        assert_eq!(
            symbol_value(&ours, sym),
            symbol_value(&theirs, sym),
            "{sym}"
        );
    }
}

/// The segments, fill and regions after an OVERLAY's closing brace apply
/// to its members, the segments to those that name none of their own, as
/// GNU ld's grammar has them.
#[test]
fn an_overlays_trailing_phdrs_apply_to_its_members() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .foo,\"a\"\n.byte 1\n\
         .section .bar,\"a\"\n.byte 2\n",
        &[],
    );
    let script = write_file(
        &t,
        "o.ld",
        "PHDRS { text PT_LOAD; foo PT_LOAD; bar PT_LOAD; }\n\
         SECTIONS { .text 0x10000 : { *(.text) } :text\n\
         OVERLAY 0x20000 : { .foo { *(.foo) } .bar { *(.bar) } :bar } :foo =0x90,\n}\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    let headers = |exe: &Path| -> String {
        let text = readelf_stdout(&["-lW"], exe);
        text[text.find("Program Headers").unwrap_or(0)..].to_string()
    };
    assert_eq!(headers(&ours), headers(&theirs));
}

/// Every member of an `OVERLAY ... >region` advances the region past its
/// end, as in GNU ld: the next section in the region starts after the
/// largest member, not the first, and its load address follows the last
/// member's in the `AT>` region.
#[test]
fn an_overlay_in_a_region_advances_it_past_its_largest_member() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .ov1,\"ax\"\n.byte 1,1\n\
         .section .ov2,\"ax\"\n.byte 2,2,2\n.section .ov3,\"ax\"\n.byte 3\n\
         .section .after,\"aw\"\n.byte 9\n",
        &[],
    );
    let script = write_file(
        &t,
        "o.ld",
        "MEMORY { ROM (rx) : ORIGIN = 0x100000, LENGTH = 64K\n\
         RAM (rwx) : ORIGIN = 0x200000, LENGTH = 64K }\n\
         SECTIONS { .text : { *(.text) } >ROM\n\
         OVERLAY : { .ov1 { *(.ov1) } .ov2 { *(.ov2) } .ov3 { *(.ov3) } } >RAM AT>ROM\n\
         .after : { *(.after) } >RAM }\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(find(&allocated(&ours), ".after").1, 0x200003);
    assert_eq!(allocated(&ours), allocated(&theirs));
    assert_eq!(load_segments(&ours), load_segments(&theirs));
}

/// An output section that receives no input but defines symbols takes the
/// address its region gives it, as in GNU ld and lld: `heap_start` is in
/// RAM, not where the ROM section before it ended.
#[test]
fn an_empty_section_defining_symbols_is_placed_in_its_region() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.data\n.byte 9\n",
        &[],
    );
    let script = write_file(
        &t,
        "o.ld",
        "MEMORY { ROM (rx) : ORIGIN = 0x100000, LENGTH = 64K\n\
         RAM (w) : ORIGIN = 0x200000, LENGTH = 64K }\n\
         SECTIONS { .text : { *(.text) } >ROM\n\
         .heap (NOLOAD) : { heap_start = .; heap_plus = 5; } >RAM\n\
         after = .;\n.data : { *(.data) } >RAM }\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(symbol_value(&ours, "heap_start"), Some(0x200000));
    for sym in ["heap_start", "heap_plus", "after"] {
        assert_eq!(
            symbol_value(&ours, sym),
            symbol_value(&theirs, sym),
            "{sym}"
        );
    }
}

/// Every member of an OVERLAY starts at the group's address, even one whose
/// inputs are more aligned than it: GNU ld gives the members after the
/// first `ADDR(first)` as their address, so an aligned input is padded
/// inside the member rather than moving its start.
#[test]
fn overlay_members_share_an_unaligned_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .ov1,\"ax\"\n.byte 1,1\n\
         .section .ov2,\"ax\"\n.p2align 5\n.byte 2,2,2\n.section .after,\"aw\"\n.byte 9\n",
        &[],
    );
    let script = write_file(
        &t,
        "o.ld",
        "SECTIONS { .text 0x100000 : { *(.text) }\n\
         OVERLAY 0x200004 : AT(0x300000) { .ov1 { *(.ov1) } .ov2 { *(.ov2) } }\n\
         .after : { *(.after) } }\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    let secs = allocated(&ours);
    assert_eq!(find(&secs, ".ov2").1, 0x200004, "{secs:?}");
    assert_eq!(secs, allocated(&theirs));
    assert_eq!(
        symbol_value(&ours, "_start"),
        symbol_value(&theirs, "_start")
    );
}

/// A script of MEMORY alone lays the image out as an empty SECTIONS
/// command would, every section placed in the region its attributes pick:
/// GNU ld's layout under `-T`. Read as an input file it is accepted too,
/// with no "did you forget -T?" warning.
#[test]
fn a_memory_only_script_places_sections_in_its_regions() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "m.s",
        ".text\n.globl _start\n_start:\n mov dv(%rip), %edi\n sub $5, %edi\n\
         mov $60, %eax\n syscall\n.data\ndv: .long 5\n.bss\n.long 0\n",
        &[],
    );
    let script = write_file(
        &t,
        "m.ld",
        "MEMORY { ROM (rx) : ORIGIN = 0x900000, LENGTH = 1M\n\
         RAM (w) : ORIGIN = 0xa00000, LENGTH = 1M }\nfoo = 0x1234;\n",
    );
    let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(run(&ours).status.code(), Some(0));
    let theirs = t.path("gnu.out");
    gnu_ld(ld, &[], &theirs, &script, &obj);
    assert_eq!(allocated(&ours), allocated(&theirs));
    assert_eq!(load_segments(&ours), load_segments(&theirs));
    assert_eq!(symbol_value(&ours, "foo"), Some(0x1234));

    let (exe, out) = t.link(&[script.to_str().unwrap()]);
    assert_success(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("did you forget -T"), "{stderr}");
    assert_eq!(run(&exe).status.code(), Some(0));
    let secs = allocated(&exe);
    assert_eq!(find(&secs, ".text").1, 0x900000, "{secs:?}");
    assert_eq!(find(&secs, ".data").1, 0xa00000, "{secs:?}");
}

/// An input script that asks nothing of the link (empty, comments only, or
/// only TARGET) is accepted, as GNU ld and lld accept it; binary data is
/// still no script.
#[test]
fn input_scripts_asking_nothing_are_accepted() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    for (name, text) in [
        ("empty.ld", ""),
        ("comment.ld", "/* nothing here */\n"),
        ("target.ld", "TARGET(elf64-x86-64)\n"),
    ] {
        let script = write_file(&t, name, text);
        let (exe, out) = t.link(&[script.to_str().unwrap()]);
        assert_success(&out);
        assert_eq!(run(&exe).status.code(), Some(0), "{name}");
    }
    let garbage = t.path("zero.bin");
    std::fs::write(&garbage, [0u8; 64]).unwrap();
    let (_, out) = t.link(&[garbage.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("unrecognized file type"),
        "{stderr}"
    );
}

/// Within a PHDRS LOAD, ld lays the sections out in the file by load
/// address (offset = p_offset + lma - p_paddr), whatever their addresses:
/// across a gap of more than a page, across one inside a page, for OVERLAY
/// members at one address, and for an `AT()` that moves one. The segment's
/// file and memory sizes run the same way. bald placed them by address, so
/// such a LOAD did not cover its sections.
#[test]
fn a_phdrs_load_lays_its_sections_out_by_load_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .foo,\"a\"\n.byte 1\n\
         .section .bar,\"a\"\n.byte 2\n",
        &[],
    );
    let head =
        "PHDRS { text PT_LOAD; data PT_LOAD; }\nSECTIONS { .text 0x10000 : { *(.text) } :text\n";
    let layouts = [
        ".foo 0x20000 : { *(.foo) } .bar 0x20001 : { *(.bar) } }",
        ".foo 0x10100 : { *(.foo) } .bar 0x10800 : { *(.bar) } }",
        "OVERLAY 0x20000 : { .foo { *(.foo) } .bar { *(.bar) } } :text }",
        "OVERLAY 0x10100 : AT(0x10200) { .foo { *(.foo) } .bar { *(.bar) } :data } :text }",
        ".foo 0x30000 : AT(0x10400) { *(.foo) } .bar 0x10800 : { *(.bar) } }",
    ];
    // The program headers, and each section's address and file offset.
    let layout = |exe: &Path| -> String {
        // An empty LOAD's offset is another matter: only those with bytes.
        let phdrs: Vec<String> = readelf_stdout(&["-lW"], exe)
            .lines()
            .filter(|l| l.contains("LOAD") && !l.contains(" 0x000000 0x000000 "))
            .map(str::to_string)
            .collect();
        let phdrs = phdrs.join("\n");
        let sections: Vec<String> = readelf_stdout(&["-SW"], exe)
            .lines()
            .filter(|l| [".text ", ".foo ", ".bar "].iter().any(|n| l.contains(n)))
            .map(|l| {
                l.split_whitespace()
                    .skip(1)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        format!("{phdrs}\n{}", sections.join("\n"))
    };
    for (i, body) in layouts.iter().enumerate() {
        let script = write_file(&t, &format!("l{i}.ld"), format!("{head}{body}\n"));
        let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
        let theirs = t.path("gnu.out");
        gnu_ld(ld, &[], &theirs, &script, &obj);
        assert_eq!(layout(&ours), layout(&theirs), "{body}");
    }
}

/// An allocated section PHDRS puts in no LOAD (`:NONE`, or only a
/// PT_NOTE) still gets bytes in the file: ld places it past the loaded
/// image at an offset congruent to its address and warns "allocated
/// section not in segment". bald gave it no file offset and failed with an
/// internal error.
#[test]
fn a_section_phdrs_puts_in_no_load_goes_past_the_loaded_image() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .foo,\"a\"\n.quad 0x1122334455667788\n\
         .section .note.x,\"a\",%note\n.long 4,4,1\n.asciz \"abc\"\n.long 7\n\
         .data\n.long 9\n",
        &[],
    );
    let head = "PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD; note PT_NOTE; }\n\
                SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text\n";
    let tail = ".note : { *(.note.x) } :note\n.data 0x600000 : { *(.data) } :data }\n";
    let layout = |exe: &Path| -> String {
        let phdrs = readelf_stdout(&["-lW"], exe)
            .lines()
            .filter(|l| l.contains("LOAD") || l.contains("NOTE "))
            .map(str::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let sections: Vec<String> = readelf_stdout(&["-SW"], exe)
            .lines()
            .filter(|l| {
                [".text ", ".foo ", ".note ", ".data "]
                    .iter()
                    .any(|n| l.contains(n))
            })
            .map(|l| {
                l.split_whitespace()
                    .skip(1)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        format!("{phdrs}\n{}", sections.join("\n"))
    };
    let unloaded = |stderr: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(stderr)
            .lines()
            .filter_map(|l| l.split_once("allocated section `"))
            .map(|(_, rest)| rest.split('\'').next().unwrap_or("").to_string())
            .collect()
    };
    for foo in [":NONE", ":text"] {
        let script = write_file(
            &t,
            "p.ld",
            format!("{head}.foo : {{ *(.foo) }} {foo}\n{tail}"),
        );
        let (ours, out) = t.link(&["-T", script.to_str().unwrap()]);
        assert_success(&out);
        let theirs = t.path("gnu.out");
        let gnu = output_ok(
            Command::new(ld)
                .arg("-o")
                .arg(&theirs)
                .arg("-T")
                .arg(&script)
                .arg(&obj),
            "GNU ld",
        );
        assert_eq!(layout(&ours), layout(&theirs), "{foo}");
        assert_eq!(unloaded(&out.stderr), unloaded(&gnu.stderr), "{foo}");
        assert!(unloaded(&out.stderr).contains(&".note".to_string()));
    }
}

/// ld lays the declared LOADs out in the file by load address (its
/// `elf_sort_segments`), whatever order PHDRS declares them in; the program
/// header table keeps the declaration order. bald laid them out as declared.
#[test]
fn phdrs_loads_go_in_the_file_by_load_address() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .foo,\"a\"\n.quad 1\n.data\n.long 9\n",
        &[],
    );
    let scripts = [
        "PHDRS { data PT_LOAD; text PT_LOAD; }\nSECTIONS {\n\
         .text 0x400000 : { *(.text) } :text\n.foo : { *(.foo) }\n\
         .data 0x600000 : { *(.data) } :data\n.bss : { *(.bss) . += 0x100; } :data }\n",
        "PHDRS { c PT_LOAD; b PT_LOAD; a PT_LOAD; }\nSECTIONS {\n\
         .text 0x500000 : { *(.text) } :a\n.foo 0x300000 : { *(.foo) } :b\n\
         .data 0x400000 : { *(.data) } :c }\n",
    ];
    let layout = |exe: &Path| -> String {
        let phdrs = readelf_stdout(&["-lW"], exe)
            .lines()
            .filter(|l| l.contains("LOAD"))
            .map(str::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let sections: Vec<String> = readelf_stdout(&["-SW"], exe)
            .lines()
            .filter(|l| [".text ", ".foo ", ".data "].iter().any(|n| l.contains(n)))
            .map(|l| {
                l.split_whitespace()
                    .skip(1)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        format!("{phdrs}\n{}", sections.join("\n"))
    };
    for (i, text) in scripts.iter().enumerate() {
        let script = write_file(&t, &format!("s{i}.ld"), text);
        let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
        let theirs = t.path("gnu.out");
        gnu_ld(ld, &[], &theirs, &script, &obj);
        assert_eq!(layout(&ours), layout(&theirs), "{text}");
    }
}

/// A PT_LOAD declared with FILEHDR or PHDRS after one without is GNU ld's
/// error ("PHDRS and FILEHDR are not supported when prior PT_LOAD headers
/// lack them"), whatever type the earlier headers carry; ld.lld lays it
/// out. bald linked it under either driver.
#[test]
fn a_header_load_after_a_bare_load_is_gnu_lds_error() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.data\n.long 9\n",
        &[],
    );
    let body = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text\n\
                .data 0x600000 : { *(.data) } :data }\n";
    let ld_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_test_support_base::bald_executable(), &ld_lld)
        .unwrap();
    let message = "PHDRS and FILEHDR are not supported when prior PT_LOAD headers lack them";
    for (i, (phdrs, refused)) in [
        ("data PT_LOAD; text PT_LOAD FILEHDR PHDRS;", true),
        (
            "data PT_LOAD; text PT_LOAD PHDRS; note PT_NOTE FILEHDR;",
            true,
        ),
        ("text PT_LOAD FILEHDR PHDRS; data PT_LOAD;", false),
        (
            "note PT_NOTE; text PT_LOAD FILEHDR PHDRS; data PT_LOAD;",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_file(
            &t,
            &format!("h{i}.ld"),
            format!("PHDRS {{ {phdrs} }}\n{body}"),
        );
        let (_, ours) = t.link(&["-T", script.to_str().unwrap()]);
        let ours_err = String::from_utf8_lossy(&ours.stderr);
        assert_eq!(!ours.status.success(), refused, "{phdrs}: {ours_err}");
        assert_eq!(ours_err.contains(message), refused, "{phdrs}: {ours_err}");
        if let Some(ld) = system_ld() {
            let gnu = Command::new(ld)
                .arg("-T")
                .arg(&script)
                .arg(&obj)
                .arg("-o")
                .arg(t.path("gnu.out"))
                .output()
                .unwrap();
            let gnu_err = String::from_utf8_lossy(&gnu.stderr);
            assert_eq!(!gnu.status.success(), refused, "GNU ld, {phdrs}: {gnu_err}");
            assert_eq!(
                gnu_err.contains(message),
                refused,
                "GNU ld, {phdrs}: {gnu_err}"
            );
        }
        // ld.lld lays every one out, and bald run as ld.lld too.
        for linker in [Command::new(&ld_lld), reference_lld(Flavor::LdLld)] {
            let mut linker = linker;
            let out = linker
                .arg("-T")
                .arg(&script)
                .arg(&obj)
                .arg("-o")
                .arg(t.path("lld.out"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{phdrs}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn linker_script_top_level_commands_are_applied() {
    if !x86_64_host() {
        return;
    }
    // A script can supply the inputs, the output name and the entry
    // references all by itself. Parsing these and ignoring them would write
    // the wrong file, or drop an input, without saying anything.
    let mut t = TestDir::new();
    let obj = t.obj(
        "s.s",
        ".text\n.globl _start\n_start:\n mov $7, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let out = t.path("named-by-the-script.out");
    let script = write_file(
        &t,
        "all.ld",
        format!(
            "OUTPUT_FORMAT(\"elf64-x86-64\")\nOUTPUT_ARCH(i386:x86-64)\nOUTPUT(\"{}\")\nSTARTUP({})\nEXTERN(_start)\n\
             SECTIONS {{\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : {{ *(.text) }}\n\
             .rodata : {{ *(.rodata) }}\n  .data : {{ *(.data) }}\n  .bss : {{ *(.bss) }}\n}}\n",
            out.display(),
            obj.display()
        ),
    );
    // No -o and no input on the command line: the script supplies both.
    let result = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["-T", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert_success(&result);
    assert!(out.exists(), "OUTPUT() should have named the file");
    assert_eq!(run(&out).status.code(), Some(7));

    // A script for another machine is refused, not half-applied.
    let wrong = write_file(
        &t,
        "wrong.ld",
        "OUTPUT_FORMAT(\"elf64-x86-64\")\nOUTPUT_ARCH(aarch64)\nSECTIONS { .text : { *(.text) } }\n",
    );
    let result = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["-o", "/dev/null", "-T", wrong.to_str().unwrap()])
        .arg(&obj)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let err = String::from_utf8_lossy(&result.stderr);
    assert!(err.contains("aarch64"), "{err}");
}

#[test]
fn linker_script_version_and_nocrossrefs() {
    if !x86_64_host() {
        return;
    }
    // A `VERSION { ... }` command is the same grammar --version-script
    // takes, and bald applies it the same way.
    let mut t = TestDir::new();
    t.compile(
        "lib.c",
        "int public_one(void){ return 1; }\nint private_one(void){ return 2; }\n",
        &["-fPIC", "-O1"],
    );
    let script = write_file(
        &t,
        "v.ld",
        "VERSION {\n  MYLIB_1.0 { global: public_one; local: *; };\n}\n",
    );
    let so = t.link_ok(&["-shared", "-T", script.to_str().unwrap()]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &so);
    assert!(dynsyms.contains("public_one@@MYLIB_1.0"), "{dynsyms}");
    assert!(
        !dynsyms.contains("private_one"),
        "local: * should hide it:\n{dynsyms}"
    );

    // NOCROSSREFS: a reference between two sections that must not know
    // about each other fails the link, as it does in ld — this is what an
    // OVERLAY needs, since only one of its members is resident.
    let mut t = TestDir::new();
    t.compile(
        "x.s",
        ".section .ov0,\"ax\"\n.globl f0\nf0: call f1\n\
         .section .ov1,\"ax\"\n.globl f1\nf1: ret\n\
         .text\n.globl _start\n_start: ret\n",
        &[],
    );
    let crossing = write_file(
        &t,
        "cross.ld",
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         OVERLAY 0x500000 : NOCROSSREFS\n  {\n    .over0 { *(.ov0) }\n\
         .over1 { *(.ov1) }\n  }\n}\n",
    );
    let (_, out) = t.link(&["-T", crossing.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "the crossing reference should fail the link"
    );
    assert!(err.contains("NOCROSSREFS") && err.contains("f1"), "{err}");

    // Without the crossing reference the same script links.
    let apart = write_file(
        &t,
        "apart.ld",
        std::fs::read_to_string(&crossing)
            .unwrap()
            .replace(".ov0", ".nothing"),
    );
    t.link_ok(&["-T", apart.to_str().unwrap()]);
}

#[test]
fn linker_script_automatic_binning_paths_agree() {
    if !x86_64_host() {
        return;
    }

    // Over 8192 input sections takes the parallel path; a --unique pattern
    // matching nothing forces the serial one without changing the image.
    let mut t = TestDir::new();
    t.compile("prog.c", SCRIPT_FIXTURE, FIXTURE_FLAGS);
    let mut padding = String::new();
    for index in 0..9000 {
        padding.push_str(&format!(".section .bald_padding_{index},\"\"\n"));
    }
    t.compile("padding.s", &padding, &[]);
    let script = write_file(
        &t,
        "image.ld",
        SCRIPT_TEXT.replace("*(.eh_frame)", "*(.eh_frame) *(.bald_padding_*)"),
    );

    let mut images = Vec::new();
    for (name, selection) in [
        ("parallel", None),
        ("serial", Some("--unique=.bald_never_matches")),
    ] {
        let exe = t.path(name);
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-o"])
            .arg(&exe)
            .args(["-T", script.to_str().unwrap()]);
        if let Some(argument) = selection {
            command.arg(argument);
        }
        let output = command.args(&t.objects).output().unwrap();
        assert!(
            output.status.success(),
            "{name} binning failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(0), "{name} image failed");
        images.push(std::fs::read(exe).unwrap());
    }
    assert_eq!(images[0], images[1]);
}

#[test]
fn oformat_binary_writes_the_image_itself() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // `--oformat binary` is what a flash programmer takes: the loadable
    // sections at their LOAD addresses and nothing else.
    let mut t = TestDir::new();
    let obj = t.compile("fw.s", FIRMWARE_FIXTURE, &[]);
    let script = write_file(&t, "fw.ld", FIRMWARE_SCRIPT);
    let ours = t.link_ok(&["--oformat", "binary", "-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.bin");
    gnu_ld(ld, &["--oformat", "binary"], &theirs, &script, &obj);
    let (a, b) = (
        std::fs::read(&ours).unwrap(),
        std::fs::read(&theirs).unwrap(),
    );
    assert_eq!(a.len(), b.len(), "image sizes differ");
    assert_eq!(a, b, "the raw image differs from GNU ld's");
    // It is an image, not an ELF.
    assert!(!a.starts_with(b"\x7fELF"));
}

#[test]
fn print_memory_usage_reports_each_region() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile("fw.s", FIRMWARE_FIXTURE, &[]);
    let script = write_file(&t, "fw.ld", FIRMWARE_SCRIPT);
    let exe = t.path("out");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--print-memory-usage", "-o"])
        .arg(&exe)
        .args(["-T", script.to_str().unwrap()])
        .arg(&obj)
        .output()
        .unwrap();
    assert_success(&out);
    let table = String::from_utf8_lossy(&out.stdout);
    assert!(table.contains("Memory region"), "{table}");
    assert!(
        table.contains("flash:") && table.contains("512 KB"),
        "{table}"
    );
    assert!(
        table.contains("ram:") && table.contains("128 KB"),
        "{table}"
    );
    if let Some(ld) = system_ld() {
        let theirs = Command::new(ld)
            .args(["--print-memory-usage", "-o"])
            .arg(t.path("gnu.out"))
            .args(["-T", script.to_str().unwrap()])
            .arg(&obj)
            .output()
            .unwrap();
        // ld prints it on stdout too; the table is the same table.
        assert_eq!(table, String::from_utf8_lossy(&theirs.stdout));
    }
}

#[test]
fn overlapping_sections_are_named_not_asserted() {
    if !x86_64_host() {
        return;
    }
    // A script can place two sections on the same bytes. GNU ld checks for
    // that by default and names both; so does bald, instead of failing
    // somewhere inside the writer.
    let mut t = TestDir::new();
    t.compile(
        "o.s",
        ".text\n.globl _start\n_start: ret\n.section .rodata\n.quad 1\n.quad 2\n",
        &[],
    );
    let script = write_file(
        &t,
        "overlap.ld",
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         .rodata 0x400000 + SIZEOF_HEADERS : { *(.rodata) }\n}\n",
    );
    let (_, out) = t.link(&["-T", script.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the overlap should fail the link");
    assert!(
        err.contains("overlaps section") && err.contains(".text") && err.contains(".rodata"),
        "{err}"
    );
    // And the check can be turned off, as in ld.
    t.link_ok(&["-T", script.to_str().unwrap(), "--no-check-sections"]);
}

#[test]
fn trace_symbol_and_cref_report_who_uses_a_name() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "def.c",
        "int table[4] = {1,2,3,4};\nint main(void){ return table[0] - 1; }\n",
        &["-O1"],
    );
    t.compile(
        "use.c",
        "extern int table[4];\nint use(void){ return table[1]; }\n",
        &["-O1"],
    );
    let exe = t.path("out");
    let run_with = |flags: &[&str]| -> (String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&exe)
            .args(flags)
            .args(&t.objects)
            .args(["-e", "main"])
            .output()
            .unwrap();
        assert_success(&out);
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (_, err) = run_with(&["-y", "table"]);
    assert!(err.contains("def.o: definition of table"), "{err}");
    assert!(err.contains("use.o: reference to table"), "{err}");
    let (table, _) = run_with(&["--cref"]);
    assert!(table.contains("Cross Reference Table"), "{table}");
    let lines: Vec<&str> = table.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.starts_with("table"))
        .expect("a row for `table`");
    assert!(
        lines[at].contains("def.o"),
        "the definer comes first: {}",
        lines[at]
    );
    assert!(
        lines[at + 1].contains("use.o"),
        "then the referencers: {}",
        lines[at + 1]
    );
}

#[test]
fn compatibility_flags_are_classified_by_effect() {
    // Tuning hints and requests for behavior Bald already provides are safe
    // compatibility no-ops. Options that would change layout or diagnostics
    // must fail instead of being silently ignored.
    let mut t = TestDir::new();
    t.compile("a.s", ".globl _start\n_start: ret\n", &[]);
    for flag in [
        "--no-keep-memory",
        "--reduce-memory-overheads",
        "--hash-size=1021",
        "--strip-discarded",
        "--no-warn-search-mismatch",
        // 32-bit ARM's options: on another target they change nothing.
        "--target1-abs",
        "--target1-rel",
        "--target2=got-rel",
        "--pic-veneer",
        "--no-merge-exidx-entries",
        "--no-long-plt",
        "--long-plt",
        // What bald's ppc32 target does anyway.
        "--secure-plt",
    ] {
        // -static: on a Mach-O host the object is Mach-O, and an executable
        // that links no dylib must say it is static.
        t.link_ok(&[flag, "-static", "-e", "_start"]);
    }
    for flag in ["--be8", "--bss-plt"] {
        let (_, out) = t.link(&[flag, "-static", "-e", "_start"]);
        assert!(
            !out.status.success(),
            "{flag} was silently accepted even though Bald does not implement it"
        );
    }
}

#[test]
fn emit_relocs_describes_what_the_linker_wrote() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "big.c",
        "#include <stddef.h>\n\
         static int arr[8] = {1,2,3,4,5,6,7,8};\n\
         static const char *names[3] = {\"a\",\"bb\",\"ccc\"};\n\
         int counter;\n\
         static int helper(int x){ return x*3; }\n\
         int (*fp)(int) = helper;\n\
         struct S { int a; const char *n; };\n\
         static struct S table[3] = {{1,\"x\"},{2,\"y\"},{3,\"z\"}};\n\
         int lookup(int k){ return table[k % 3].a + (int)(size_t)names[k % 3]; }\n\
         int main(void){ counter = arr[2] + helper(4) + fp(1) + lookup(1); return counter & 1; }\n",
        &["-O1", "-fno-asynchronous-unwind-tables"],
    );
    let exe = t.link_ok(&["--emit-relocs", "-e", "main"]);

    // The sections are there, non-alloc, pointing at what they relocate.
    let sections = readelf_stdout(&["-SW"], &exe);
    assert!(sections.contains(".rela.text"), "{sections}");
    assert!(sections.contains(".rela.data"), "{sections}");
    // And every record describes the bytes the linker wrote.
    let (checked, bad) = verify_emitted_relocs(&exe);
    assert!(checked >= 8, "expected relocations to check, got {checked}");
    assert!(
        bad.is_empty(),
        "{} records disagree:\n{}",
        bad.len(),
        bad.join("\n")
    );

    // Same, with the collector and with a position-independent image, where
    // the addresses and the symbol table both look different.
    for flags in [
        vec!["--emit-relocs", "--gc-sections", "-e", "main"],
        vec!["-q", "-e", "main"],
    ] {
        let exe = t.link_ok(&flags);
        let (checked, bad) = verify_emitted_relocs(&exe);
        assert!(checked >= 8, "{flags:?}: only {checked} checked");
        assert!(bad.is_empty(), "{flags:?}:\n{}", bad.join("\n"));
    }
}

#[test]
fn emit_relocs_names_imports_and_merged_strings() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    // A dynamic C++ program: calls through the PLT must name the imported
    // symbol (they are not in an ordinary .symtab at all), and references
    // into merged string data must name the section and the offset the
    // fragment ended up at.
    let t = TestDir::new();
    let src = write_file(
        &t,
        "cpp.cc",
        "#include <string>\n#include <vector>\n\
         struct T { virtual ~T(){} virtual int v(){ return 7; } };\n\
         struct U : T { int v() override { return 9; } };\n\
         static std::vector<int> vec{1,2,3};\n\
         int run(){ U u; std::string s = \"hello world, a longer string\";\n\
           return u.v() + (int)s.size() + vec[1]; }\n\
         int main(){ try { return run(); } catch (...) { return 1; } }\n",
    );
    let exe = t.path("cpp.out");
    let build = driver(&t, "g++")
        .args(["-O1", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,--emit-relocs")
        .output()
        .unwrap();
    if !build.status.success() {
        eprintln!("skipping: no working C++ toolchain here");
        return;
    }
    assert_eq!(run(&exe).status.code(), Some(39));
    let relocs = readelf_stdout(&["-rW"], &exe);
    assert!(
        relocs
            .lines()
            .any(|l| l.contains("PLT32") && l.contains("_Z")),
        "a call to an imported C++ symbol should name it:\n{relocs}"
    );
    assert!(
        !relocs.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // A record with no symbol at all: index 0 in r_info.
            f.len() > 3 && f[0].len() == 16 && f[1].ends_with("00000000")
        }),
        "every record should name a symbol:\n{relocs}"
    );
    let (checked, bad) = verify_emitted_relocs(&exe);
    assert!(checked >= 10, "only {checked} checked");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn linker_script_region_overflow_is_an_error() {
    if !x86_64_host() {
        return;
    }
    // A region too small for what the script puts in it is a link error, not
    // an image whose sections quietly overlap.
    let mut t = TestDir::new();
    t.compile("fw.s", FIRMWARE_FIXTURE, &[]);
    let script = write_file(
        &t,
        "small.ld",
        FIRMWARE_SCRIPT.replace("LENGTH = 128K", "LENGTH = 4"),
    );
    let (_, out) = t.link(&["-T", script.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the overflowing link should fail");
    assert!(err.contains("ram") && err.contains("overflow"), "{err}");
}

/// A script read as an input file that describes output sections: GNU ld
/// warns that `-T` was probably meant, and lld applies it as `-T` would,
/// which bald follows. A second SECTIONS script is still an error.
#[test]
fn a_positional_script_with_sections_augments_the_default_layout_like_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // GNU ld warns and appends a positional script with output sections to
    // its default script, so the link differs from `-T` (F328).
    let mut t = TestDir::new();
    let obj = t.compile(
        "pos.s",
        ".globl _start\n_start: ret\n.section .foo,\"a\"\n.quad 7\n.data\n.quad 1\n",
        &[],
    );
    let layout = "SECTIONS { . = 0x500000; .text : { *(.text) } .myfoo : { *(.foo) } \
                  .data : { *(.data) } }\n";
    let path = write_file(&t, "full.ld", layout);
    let (positional, out) = t.link(&[path.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("did you forget -T"), "{err}");
    let theirs = t.path("gnu.out");
    output_ok(
        Command::new(ld).arg("-o").arg(&theirs).arg(&obj).arg(&path),
        "GNU ld",
    );
    assert_eq!(allocated(&positional), allocated(&theirs));
    let (dash_t, out) = t.link(&["-T", path.to_str().unwrap()]);
    assert!(out.status.success());
    let sections = readelf_stdout(&["-SW"], &dash_t);
    assert!(sections.contains(".myfoo"), "{sections}");
}

/// A positional script whose SECTIONS only add sections joins the default
/// layout after its last allocated section, as GNU ld appends it to its
/// default script, rather than replacing the layout (lld) and leaving a
/// dynamic program's headers unmapped. Its sections then follow `.bss`,
/// whose zeros the file holds.
#[test]
fn a_positional_script_that_only_adds_sections_joins_the_default_layout() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "m.c",
        "#include <stdio.h>\n\
         __attribute__((section(\".foo\"), used)) int foo_data[4] = {1, 2, 3, 4};\n\
         static char zeros[100];\n\
         extern int __foo_start[], __foo_end[];\n\
         int main(void) { printf(\"n=%ld first=%d %d\\n\", (long)(__foo_end - __foo_start), \
         __foo_start[0], zeros[7]); return 0; }\n",
    );
    let script = write_file(
        &t,
        "adds.ld",
        "SECTIONS { .foo : { __foo_start = .; KEEP(*(.foo)) __foo_end = .; } }\n",
    );
    for flags in [&["-pie"][..], &["-no-pie"], &["-static"]] {
        if flags == ["-static"] && !glibc_static_available() {
            continue;
        }
        let exe = t.path("adds.out");
        let out = driver(&t, "gcc")
            .args(flags)
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg(&script)
            .output()
            .unwrap();
        assert_success(&out);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("did you forget -T"),
            "{out:?}"
        );
        let r = run(&exe);
        assert_eq!(
            String::from_utf8_lossy(&r.stdout),
            "n=4 first=1 0\n",
            "{flags:?}"
        );
        let secs = section_table(&exe);
        assert!(find(&secs, ".foo").1 > find(&secs, ".bss").1, "{secs:?}");
    }
}

#[test]
fn linker_script_insert_adds_to_the_built_in_layout() {
    if !x86_64_host() {
        return;
    }
    // `INSERT AFTER` adds output sections to the built-in layout rather than
    // replacing it.
    let mut t = TestDir::new();
    t.compile(
        "ins.c",
        "typedef unsigned long u64;\n\
         static void sys_exit(int c){ __asm__ volatile(\"syscall\"::\"a\"(60L),\"D\"((long)c)); \
             __builtin_unreachable(); }\n\
         __attribute__((section(\".mytable\"), used)) int a1 = 11;\n\
         __attribute__((section(\".mytable\"), used)) int a2 = 31;\n\
         int payload = 5;\n\
         extern char start_here[], end_here[];\n\
         void _start(void){\n\
           int bad = 0;\n\
           if (end_here - start_here != 8) bad |= 1;\n\
           if ((u64)start_here % 4096) bad |= 2;\n\
           if (a1 + a2 != 42 || payload != 5) bad |= 4;\n\
           sys_exit(bad);\n\
         }\n",
        &["-O1", "-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = write_file(
        &t,
        "insert.ld",
        "SECTIONS {\n  .mystuff ALIGN(4096) : { start_here = .; KEEP(*(.mytable)) end_here = .; }\n}\n\
         INSERT AFTER .data;\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let r = run(&exe);
    assert_eq!(
        r.status.code(),
        Some(0),
        "insert-mode layout is wrong (bitmask)"
    );

    let secs = section_table(&exe);
    // Placed after .data, page-aligned as the script asked, and the built-in
    // sections are still where the linker puts them.
    assert!(find(&secs, ".mystuff").1 > find(&secs, ".data").1);
    assert_eq!(find(&secs, ".mystuff").1 % 4096, 0);
    assert_eq!(find(&secs, ".mystuff").2, 8);
    assert!(find(&secs, ".text").1 < find(&secs, ".data").1);
}

/// Every INSERT counts, as in GNU ld: each moves the commands since the
/// previous one, whether they share a script or come in `-T` scripts of
/// their own.
#[test]
fn linker_script_inserts_each_move_their_own_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ins.s",
        ".globl _start\n_start: call mt\nret\n.section .mytext,\"ax\"\nmt: ret\n\
         .section .mydata,\"aw\"\n.quad 7\n.data\n.quad 1\n",
        &[],
    );
    let data = "SECTIONS { .mydata : { md_start = .; *(.mydata) } } INSERT AFTER .data;\n";
    let text = "SECTIONS { .mytext : { mt_start = .; *(.mytext) } } INSERT BEFORE .text;\n";
    let one = write_file(&t, "one.ld", format!("{data}{text}"));
    let (first, second) = (write_file(&t, "d.ld", data), write_file(&t, "t.ld", text));
    for args in [
        vec!["-T", one.to_str().unwrap()],
        vec![
            "-T",
            first.to_str().unwrap(),
            "-T",
            second.to_str().unwrap(),
        ],
    ] {
        let exe = t.link_ok(&args);
        let secs = section_table(&exe);
        let at = |name: &str| secs.iter().position(|s| s.0 == name).unwrap();
        assert_eq!(at(".mytext") + 1, at(".text"), "{args:?}: {secs:?}");
        assert_eq!(at(".data") + 1, at(".mydata"), "{args:?}: {secs:?}");
        assert_eq!(
            symbol_value(&exe, "mt_start"),
            Some(find(&secs, ".mytext").1)
        );
        assert_eq!(
            symbol_value(&exe, "md_start"),
            Some(find(&secs, ".mydata").1)
        );
    }
}

/// INSERT scripts ahead of a script with a full SECTIONS command insert into
/// that script's layout, as GNU ld does, placing BEFORE ahead of the `.`
/// assignment that leads the named section. Each script's INCLUDE resolves
/// next to that script, however many INSERT scripts are read after it.
#[test]
fn linker_script_inserts_into_a_later_full_script() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ins.s",
        ".globl _start\n_start: ret\n.data\n.quad 1\n\
         .section .foo,\"aw\"\n.quad 2\n.section .bar,\"aw\"\n.quad 3\n",
        &[],
    );
    for dir in ["a", "b"] {
        std::fs::create_dir_all(t.path(dir)).unwrap();
    }
    write_file(
        &t,
        "a/foo.inc",
        "SECTIONS { .foo : { foo_start = .; *(.foo) } } INSERT AFTER .text;\n",
    );
    let foo = write_file(&t, "a/foo.ld", "INCLUDE foo.inc\n");
    let bar = write_file(
        &t,
        "b/bar.ld",
        "SECTIONS { .bar : { *(.bar) } } INSERT BEFORE .data;\n",
    );
    let full = write_file(
        &t,
        "full.ld",
        "SECTIONS { . = 0x10000; .text : { *(.text) } . = ALIGN(0x1000);\n\
         .data : { *(.data) } }\n",
    );
    // foo.ld's INCLUDE is found through -L, as in GNU ld.
    let include_dir = t.path("a");
    let (foo, bar, full, include_dir) = (
        foo.to_str().unwrap(),
        bar.to_str().unwrap(),
        full.to_str().unwrap(),
        include_dir.to_str().unwrap(),
    );
    // Into the built-in layout, the second script read after the first.
    let exe = t.link_ok(&["-L", include_dir, "-T", foo, "-T", bar]);
    let secs = section_table(&exe);
    let at =
        |secs: &[(String, u64, u64)], name: &str| secs.iter().position(|s| s.0 == name).unwrap();
    assert_eq!(at(&secs, ".text") + 1, at(&secs, ".foo"), "{secs:?}");
    assert_eq!(at(&secs, ".bar") + 1, at(&secs, ".data"), "{secs:?}");
    for args in [
        vec!["-L", include_dir, "-T", foo, "-T", full],
        vec!["-L", include_dir, "-T", foo, "-T", bar, "-T", full],
    ] {
        let exe = t.link_ok(&args);
        let secs = section_table(&exe);
        let alloc: Vec<&str> = (secs.iter())
            .filter(|s| s.1 != 0)
            .map(|s| s.0.as_str())
            .collect();
        let bar = args.len() == 8;
        let expected: &[&str] = if bar {
            &[".text", ".foo", ".bar", ".data"]
        } else {
            // An orphan, after the sections like it, as in GNU ld.
            &[".text", ".foo", ".data", ".bar"]
        };
        assert_eq!(alloc, expected, "{args:?}: {secs:?}");
        assert_eq!(find(&secs, ".text").1, 0x10000, "{args:?}: {secs:?}");
        // Both inserted ahead of `. = ALIGN(0x1000)`, so .data still starts
        // the next page.
        assert_eq!(find(&secs, ".foo").1, 0x10001, "{args:?}: {secs:?}");
        assert_eq!(find(&secs, ".data").1, 0x11000, "{args:?}: {secs:?}");
        assert_eq!(symbol_value(&exe, "foo_start"), Some(0x10001));
    }
    // GNU ld finds nothing to insert next to in a script read before.
    let (_, out) = t.link(&["-L", include_dir, "-T", full, "-T", foo]);
    assert!(!out.status.success());
}

/// An INSERT script may place its sections in the MEMORY regions and PHDRS
/// segments of the full script read after it, as GNU ld and lld allow; read
/// without one, its `:segment` has no PHDRS command to name.
#[test]
fn linker_script_insert_uses_a_later_scripts_phdrs() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "insm.s",
        ".globl _start\n_start: ret\n.data\n.quad 1\n.section .foo,\"ax\"\nnop\n",
        &[],
    );
    let insert = write_file(
        &t,
        "insm.ld",
        "SECTIONS { .foo : { *(.foo) } > ROM :text } INSERT AFTER .text;\n",
    );
    let full = write_file(
        &t,
        "fullm.ld",
        "MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 64K\n\
         RAM (rw) : ORIGIN = 0x80000, LENGTH = 64K }\n\
         PHDRS { text PT_LOAD; data PT_LOAD; }\n\
         SECTIONS { .text : { *(.text) } > ROM :text\n\
         .data : { *(.data) } > RAM :data }\n",
    );
    let (insert, full) = (insert.to_str().unwrap(), full.to_str().unwrap());
    let exe = t.link_ok(&["-T", insert, "-T", full]);
    let secs = section_table(&exe);
    assert_eq!(find(&secs, ".text").1, 0x10000, "{secs:?}");
    assert_eq!(find(&secs, ".foo").1, 0x10001, "{secs:?}");
    assert_eq!(find(&secs, ".data").1, 0x80000, "{secs:?}");
    let (_, out) = t.link(&["-T", insert]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("needs a PHDRS command"), "{stderr}");
}

/// Every allocated note must be inside a PT_NOTE: at runtime notes are
/// reachable only through the program headers.
#[test]
fn program_headers_cover_every_allocated_note() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "n.c",
        "#include <stdio.h>\nint main(void){puts(\"note\");return 0;}\n",
    );
    let exe = t.path("n.out");
    let out = driver(&t, "gcc")
        .args(["-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,--build-id")
        .output()
        .unwrap();
    assert_success(&out);

    let notes: Vec<(String, u64, u64)> = section_table(&exe)
        .into_iter()
        .filter(|(name, addr, _)| name.starts_with(".note") && *addr != 0)
        .collect();
    assert!(notes.len() >= 2, "expected several notes, got {notes:?}");
    let segs: Vec<(u64, u64)> = note_segments(&exe);
    for (name, addr, size) in &notes {
        assert!(
            segs.iter()
                .any(|&(start, len)| *addr >= start && addr + size <= start + len),
            "{name} at {addr:#x}+{size:#x} is in no PT_NOTE: {segs:x?}"
        );
    }
    // And a note segment's alignment must be one every note inside it
    // agrees with, or a reader walking the segment steps past a header.
    for line in readelf_stdout(&["-lW"], &exe).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() != Some(&"NOTE") {
            continue;
        }
        let (addr, size) = (
            u64::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap(),
            u64::from_str_radix(f[4].trim_start_matches("0x"), 16).unwrap(),
        );
        let align = u64::from_str_radix(f[7].trim_start_matches("0x"), 16).unwrap();
        for (name, na, ns) in &notes {
            if *na >= addr && na + ns <= addr + size {
                assert_eq!(na % align, 0, "{name} is not aligned to its segment");
            }
        }
    }
}

#[test]
fn linker_script_reverse_nested_sorts_and_asciz_match_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // Two files whose names sort the other way from the command line, so a
    // file sort shows, and sections whose names, alignments and constructor
    // priorities each disagree with input order.
    let section = |name: &str, align: u32, byte: u32| {
        format!(".section {name},\"a\"\n.balign {align}\n.byte {byte:#x}\n")
    };
    let mut zz = String::new();
    let mut aa = String::new();
    for (name, align, byte) in [
        (".t.b", 1, 0x1b),
        (".t.a", 1, 0x1a),
        (".t.c", 1, 0x1c),
        (".u.x", 1, 0x21),
        (".v.b", 1, 0x3b),
        (".v.a", 1, 0x3a),
        (".w.b", 4, 0x4b),
        (".w.a", 4, 0x4a),
        (".w.d", 16, 0x4d),
        (".w.c", 16, 0x4c),
        (".init_array.200", 1, 0x52),
        (".init_array.30", 1, 0x53),
        (".init_array.1000", 1, 0x51),
        (".fini_array.300", 1, 0x63),
        (".dtors.65000", 1, 0x65),
        (".fini_array", 1, 0x60),
        (".x", 1, 0x99),
        (".y", 4, 0x98),
        (".z", 8, 0x97),
    ] {
        zz.push_str(&section(name, align, byte));
    }
    for (name, byte) in [(".t.a", 0xaa), (".u.x", 0xa2), (".v.a", 0xa3)] {
        aa.push_str(&section(name, 1, byte));
    }
    let mut t = TestDir::new();
    let zz = t.compile("zz.s", &zz, &[]);
    let aa = t.compile("aa.s", &aa, &[]);
    let script = write_file(
        &t,
        "sort.ld",
        "SECTIONS {\n\
           .a : { *(REVERSE(.t.*)) }\n\
           .b : { REVERSE(*)(.u.*) }\n\
           .c : { SORT(*)(SORT(.v.*)) }\n\
           .d : { *(SORT_BY_ALIGNMENT(SORT_BY_NAME(.w.*))) }\n\
           .e : { *(SORT_BY_INIT_PRIORITY(REVERSE(.init_array.*))) }\n\
           .f : { *(SORT_BY_INIT_PRIORITY(.fini_array*) SORT_BY_INIT_PRIORITY(.dtors.*)) }\n\
           .g : { ASCIZ \"hi\\tthere\\101\" LINKER_VERSION BYTE(7) }\n\
           .h : { *(.x) *(.y) FILL(0x77) *(.z) SHORT(0x1234) } =0x55\n\
         }\n",
    );
    let ours = t.link_ok(&["-r", "-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.o");
    output_ok(
        Command::new(ld)
            .args(["-r", "-o"])
            .arg(&theirs)
            .arg("-T")
            .arg(&script)
            .args([&zz, &aa]),
        "GNU ld",
    );

    // A relocatable link writes the script's bytes too: data, and the fill
    // patterns padding is made of.
    for section in [".a", ".b", ".c", ".d", ".e", ".f", ".g", ".h"] {
        assert_eq!(
            contents(&ours, section),
            contents(&theirs, section),
            "{section} contents differ from GNU ld"
        );
    }
}

#[test]
fn load_addresses_follow_gnu_lds_rules() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // Sections whose alignments disagree with where the cursor sits, so each
    // rule for a load address shows: AT>, AT> into the run region,
    // ALIGN_WITH_INPUT, an explicit ALIGN, the previous section's load
    // region passed on, and the address-to-load-address difference of the
    // last section in a region, rounded to the section's alignment.
    let mut t = TestDir::new();
    let obj = t.compile(
        "lma.s",
        ".globl _start\n.text\n_start: .byte 1,2,3\n\
         .section .rodata,\"a\"\n.p2align 3\n.byte 9,9,9\n\
         .section .data,\"aw\"\n.p2align 4\n.byte 4,5,6\n\
         .section .data2,\"aw\"\n.p2align 5\n.byte 7\n\
         .section .bss,\"aw\",@nobits\n.p2align 4\n.zero 5\n",
        &[],
    );
    let memory =
        "MEMORY { rom : ORIGIN = 0x1000, LENGTH = 4K  ram : ORIGIN = 0x8004, LENGTH = 4K }";
    let cases = [
        ".text : { *(.text) } >rom .rodata : { *(.rodata) } >rom \
         .data : { *(.data) } >ram AT>rom .zz : { BYTE(1) } >ram .bss : { *(.bss) } >ram",
        ".text : { *(.text) } >rom .data : ALIGN_WITH_INPUT { *(.data) } >ram AT>rom \
         .data2 : ALIGN_WITH_INPUT { *(.data2) } >ram AT>rom",
        ".text : { *(.text) } >rom .data : AT(0x1003) { *(.data) } >ram .data2 : { *(.data2) } >ram",
        ".text : { *(.text) } >rom .data : { *(.data) } >rom AT>rom .data2 : { *(.data2) } >rom AT>rom",
        ".text : { *(.text) } >rom .data : AT(0x1100) { *(.data) } >ram \
         .rodata : { *(.rodata) } >rom .data2 : { *(.data2) } >ram",
        ".text : { *(.text) } >rom .data : ALIGN(64) { *(.data) } >ram AT>rom \
         .data2 : { *(.data2) } >ram AT>rom",
    ];
    let bare = [
        ". = 0x1000; .text : { *(.text) } .data : AT(0x5003) { *(.data) } . = 0x2000; .data2 : { *(.data2) }",
        ". = 0x1000; .text : AT(0x8001) { *(.text) } .rodata 0x3000 : { *(.rodata) } .data : { *(.data) }",
    ];
    // A region its attributes pick is not one the section names, so the
    // previous section's load region does not pass to it, and `AT>` alone
    // also gives the run-time region.
    let picked = "MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 4K  ram (rw!x) : ORIGIN = 0x8004, LENGTH = 4K }";
    let attributed = [
        ".text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } >ram AT>rom \
         .data2 : { *(.data2) } .bss : { *(.bss) }",
        ".text : { *(.text) } .data : { *(.data) } AT>rom .data2 : { *(.data2) } \
         .rodata : { *(.rodata) }",
    ];
    let scripts = cases
        .iter()
        .map(|body| format!("{memory} SECTIONS {{ {body} }}"))
        .chain(bare.iter().map(|body| format!("SECTIONS {{ {body} }}")))
        .chain(
            attributed
                .iter()
                .map(|body| format!("{picked} SECTIONS {{ {body} }}")),
        );
    let addresses = |exe: &Path| -> Vec<String> {
        let o = Command::new("objdump")
            .arg("-h")
            .arg(exe)
            .output()
            .expect("objdump");
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f.len() >= 7 && f[1].starts_with('.') && !f[1].contains("note"))
                    .then(|| format!("{} vma {} lma {}", f[1], f[3], f[4]))
            })
            .collect()
    };
    let image = |exe: &Path| -> Vec<u8> {
        let bin = exe.with_extension("bin");
        assert!(
            Command::new("objcopy")
                .args(["-O", "binary"])
                .arg(exe)
                .arg(&bin)
                .status()
                .unwrap()
                .success()
        );
        std::fs::read(bin).unwrap()
    };
    for (i, text) in scripts.enumerate() {
        let script = write_file(&t, &format!("lma{i}.ld"), &text);
        let ours = t.link_ok(&["-T", script.to_str().unwrap()]);
        let ours_copy = t.path(&format!("ours{i}"));
        std::fs::rename(&ours, &ours_copy).unwrap();
        let theirs = t.path(&format!("gnu{i}"));
        gnu_ld(ld, &[], &theirs, &script, &obj);
        assert_eq!(addresses(&ours_copy), addresses(&theirs), "{text}");
        assert_eq!(
            image(&ours_copy),
            image(&theirs),
            "flashed image differs: {text}"
        );
    }
}

#[test]
fn overwrite_sections_redefines_a_description() {
    if !x86_64_host() {
        return;
    }
    // lld's OVERWRITE_SECTIONS: with no SECTIONS command the description
    // joins the built-in layout, and the program still runs; with one, it
    // replaces the description of its name where that stood.
    // GNU ld rejects the command, so bald runs as ld.lld (F309).
    let mut t = TestDir::new();
    t.compile(
        "ow.s",
        ".globl _start\n.text\n_start:\n mov $0, %edi\n mov $60, %eax\n syscall\n\
         .section .foo,\"a\"\n.byte 1\n.section .bar,\"a\"\n.byte 2\n",
        &[],
    );
    let alone = write_file(
        &t,
        "alone.ld",
        "OVERWRITE_SECTIONS { .foo : { *(.foo) *(.bar) foo_end = .; } }\n",
    );
    let exe = link_as_ld_lld(&t, &["-T", alone.to_str().unwrap()]);
    let foo = find(&section_table(&exe), ".foo").clone();
    assert_eq!(foo.2, 2, "{foo:?}");
    assert!(section_table(&exe).iter().all(|s| s.0 != ".bar"));
    assert_eq!(symbol_value(&exe, "foo_end"), Some(foo.1 + 2));
    assert_eq!(run(&exe).status.code(), Some(0));

    let replacing = write_file(
        &t,
        "replacing.ld",
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) }\n\
           .foo : { *(.foo) } .bar : { *(.bar) } }\n\
         OVERWRITE_SECTIONS { .foo : { *(.bar) *(.foo) } }\n",
    );
    let exe = link_as_ld_lld(&t, &["-T", replacing.to_str().unwrap()]);
    let secs = section_table(&exe);
    let text = find(&secs, ".text").clone();
    let foo = find(&secs, ".foo").clone();
    assert_eq!(foo.1, text.1 + text.2, "the description kept its place");
    assert_eq!(foo.2, 2);
    assert!(secs.iter().all(|s| s.0 != ".bar"), "{secs:?}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn expression_values_and_sections_match_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // GNU ld's values are numbers, absolute addresses or offsets into a
    // section, and inside an output section a number is an offset into it:
    // `size = . - start;` is `.data` + 3, not 3. Every symbol here, value
    // and section, must come out as ld has it, with and without SANE_EXPR.
    let mut t = TestDir::new();
    let obj = t.compile(
        "e.s",
        ".globl main\n.text\nmain: .byte 0xc3,0x90,0x90\n\
         .section .rodata,\"a\"\n.byte 1,2,3,4,5\n.data\n.byte 1,2,3\n",
        &[],
    );
    let body = "abs_sym = 0x500;\n\
        SECTIONS {\n\
          . = 0x1000;\n\
          .text : { t_start = .; *(.text) t_end = .; }\n\
          early = late - t_start;\n\
          . = 0x2000;\n\
          .data : {\n\
            start = .; *(.data) size = . - start; num = 0x10; absn = ABSOLUTE(0x10);\n\
            use_abs = abs_sym + 1; diff = ADDR(.text) - ADDR(.data); la = LOADADDR(.data) + 4;\n\
            al = ALIGN(16); al2 = ALIGN(start, 16); mx = MAX(start, 0x10); cmp = start > 5;\n\
            tx = ADDR(.text) + 1; lg = LOG2CEIL(0x8d0); masked = start & (1 == 1);\n\
          }\n\
          late = .;\n\
          top_num = 0x77; top_dot = . + 4; top_mx = MAX(start, 0x10); top_tx = ADDR(.text) + 1;\n\
          .rodata : { *(.rodata) }\n\
          after = (. ? 3 : 4) / 2;\n\
        }\n";
    let symbols = |exe: &Path| -> Vec<String> {
        let o = Command::new("nm").arg(exe).output().expect("nm");
        let mut lines: Vec<String> = String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| !l.ends_with(" main"))
            .map(str::to_string)
            .collect();
        lines.sort_by(|a, b| a.split(' ').nth(2).cmp(&b.split(' ').nth(2)));
        lines
    };
    for (i, prefix) in ["", "LD_FEATURE(\"SANE_EXPR\")\n"].iter().enumerate() {
        let script = write_file(&t, &format!("e{i}.ld"), format!("{prefix}{body}"));
        let ours = t.link_ok(&["-e", "main", "-T", script.to_str().unwrap()]);
        let ours_copy = t.path(&format!("ours{i}"));
        std::fs::rename(&ours, &ours_copy).unwrap();
        let theirs = t.path(&format!("gnu{i}"));
        gnu_ld(ld, &["-e", "main"], &theirs, &script, &obj);
        assert_eq!(symbols(&ours_copy), symbols(&theirs), "{prefix}");
    }
}

/// An object with one section of every kind an orphan can be.
const ORPHAN_KINDS: &str = ".globl main\n.text\nmain: .byte 0xc3\n\
    .section .text.hot,\"ax\"\n.byte 0x90\n.section .rodata,\"a\"\n.byte 1\n\
    .section .data,\"aw\"\n.byte 2\n.section .bss,\"aw\",@nobits\n.zero 4\n\
    .section .foo,\"a\"\n.byte 3\n.section .bar,\"aw\"\n.byte 4\n\
    .section .baz,\"ax\"\n.byte 5\n.section .qux,\"aw\",@nobits\n.zero 2\n\
    .section .tdata,\"awT\"\n.byte 6\n.section .tbss,\"awT\",@nobits\n.zero 8\n\
    .section .note.mine,\"a\",@note\n.balign 4\n.long 0,0,0\n\
    .section .init_array,\"aw\",@init_array\n.quad 0\n\
    .section .rodata.str,\"aMS\",@progbits,1\n.asciz \"x\"\n\
    .section .note.GNU-stack,\"\",@progbits\n";

#[test]
fn orphans_and_segments_match_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // Orphans keep their own names and go where ld's place_orphan puts them
    // (after the section of their class, else the last one their flags and
    // type match, before an assignment to `.`), in the memory region of the
    // section they follow; and the LOAD segments break where ld's do.
    let mut t = TestDir::new();
    let obj = t.compile("o.s", ORPHAN_KINDS, &[]);
    let memory = "MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 64K \
                  ram (rw!x) : ORIGIN = 0x80000, LENGTH = 64K }";
    let scripts = [
        "SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }"
            .to_string(),
        "SECTIONS { . = 0x400000; . = ALIGN(0x10); .tdata : { *(.tdata) } sym1 = .; \
         .init_array : { *(.init_array) } .qux : { *(.qux) } }"
            .to_string(),
        "SECTIONS { . = 0x1000; .text : { *(.text) } _etext = .; . = ALIGN(0x100); \
         .rodata : { *(.rodata) } .data : { *(.data) } _edata = .; .bss : { *(.bss) } _end = .; }"
            .to_string(),
        "SECTIONS { . = 0x1000; .text : { *(.text) } .zz : { BYTE(1) } .data : { *(.data) } }"
            .to_string(),
        format!(
            "{memory} SECTIONS {{ .text : {{ *(.text) }} >rom .data : {{ *(.data) }} >ram AT>rom \
             .zz : {{ BYTE(1) }} >ram }}"
        ),
        format!(
            "{memory} SECTIONS {{ .tbss : {{ *(.tbss) }} >ram sym1 = .; .rodata : {{ *(.rodata) }} >rom \
             .note.mine : {{ *(.note.mine) }} >rom .bss : {{ *(.bss) }} >ram }}"
        ),
        format!(
            "{memory} SECTIONS {{ .init_array : {{ *(.init_array) }} >ram AT>rom \
             .rodata : {{ *(.rodata) }} >rom .qux : {{ *(.qux) }} >ram .baz : {{ *(.baz) }} >rom }}"
        ),
    ];
    let lines = |exe: &Path, args: &[&str]| -> Vec<String> {
        let o = Command::new("readelf")
            .args(args)
            .arg(exe)
            .output()
            .expect("readelf");
        let mut lines: Vec<String> = String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                match args[0] {
                    // name, address, size of each section
                    "-SW" => {
                        let at = f.iter().position(|w| w.starts_with('.'))?;
                        (f.len() > at + 4 && !f[at].starts_with(".comment"))
                            .then(|| format!("{} {} {}", f[at], f[at + 2], f[at + 4]))
                    }
                    // segments without their file offsets
                    _ => matches!(f.first().copied(), Some("LOAD" | "TLS" | "NOTE"))
                        .then(|| format!("{} {}", f[0], f[2..].join(" "))),
                }
            })
            .collect();
        lines.sort();
        lines
    };
    for (i, text) in scripts.iter().enumerate() {
        let script = write_file(&t, &format!("o{i}.ld"), text);
        let ours = t.link_ok(&["-e", "main", "-T", script.to_str().unwrap()]);
        let ours_copy = t.path(&format!("ours{i}"));
        std::fs::rename(&ours, &ours_copy).unwrap();
        let theirs = t.path(&format!("gnu{i}"));
        gnu_ld(ld, &["-e", "main"], &theirs, &script, &obj);
        assert_eq!(
            lines(&ours_copy, &["-SW"]),
            lines(&theirs, &["-SW"]),
            "sections: {text}"
        );
        assert_eq!(
            lines(&ours_copy, &["-lW"]),
            lines(&theirs, &["-lW"]),
            "segments: {text}"
        );
    }
    // ld refuses a layout that splits the thread-local template.
    let split = write_file(
        &t,
        "split.ld",
        "SECTIONS { . = 0x1000; .tdata : { *(.tdata) } .data : { *(.data) } .tbss : { *(.tbss) } }",
    );
    let (_, out) = t.link(&["-e", "main", "-T", split.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("TLS sections are not adjacent"));
    // A section with no region of its own, once MEMORY declares some, is an
    // error in ld unless region attributes take it.
    let untaken = write_file(
        &t,
        "untaken.ld",
        "MEMORY { rom : ORIGIN = 0x1000, LENGTH = 64K }\n\
         SECTIONS { .text : { *(.text) } > rom .data : { *(.data) } }",
    );
    let (_, out) = t.link(&["-e", "main", "-T", untaken.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("no memory region specified"));
}

#[test]
fn relocatable_links_walk_the_script() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // Under -r the script still addresses its sections (an orphan at 0, the
    // walk resuming from its end), measures a body's ALIGN against that
    // address, and defines its symbols — which bald once left undefined.
    let mut t = TestDir::new();
    let obj = t.compile("o.s", ORPHAN_KINDS, &[]);
    let script = write_file(
        &t,
        "r.ld",
        "SECTIONS { .a : { a_start = .; *(.text) a_end = .; } \
         .b : { *(.rodata) . = ALIGN(8); BYTE(1) } . = 0x1000; .c : { *(.data) } top = 0x55; }",
    );
    let ours = t.link_ok(&["-r", "-T", script.to_str().unwrap()]);
    let theirs = t.path("gnu.o");
    output_ok(
        Command::new(ld)
            .args(["-r", "-o"])
            .arg(&theirs)
            .arg("-T")
            .arg(&script)
            .arg(&obj),
        "GNU ld",
    );
    let sections = |o: &Path| -> Vec<String> {
        let out = Command::new("readelf")
            .arg("-SW")
            .arg(o)
            .output()
            .expect("readelf");
        let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let at = f.iter().position(|w| w.starts_with('.'))?;
                let name = f[at];
                (f.len() > at + 4
                    && !name.starts_with(".rela")
                    && !matches!(name, ".symtab" | ".strtab" | ".shstrtab" | ".comment"))
                .then(|| format!("{} {} {}", name, f[at + 2], f[at + 4]))
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(sections(&ours), sections(&theirs));
    let symbols = |o: &Path| -> Vec<String> {
        let out = Command::new("nm").arg(o).output().expect("nm");
        let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.ends_with("a_start") || l.ends_with("a_end") || l.ends_with("top"))
            .map(str::to_string)
            .collect();
        v.sort();
        v
    };
    assert_eq!(symbols(&ours), symbols(&theirs));
    assert_eq!(symbols(&ours).len(), 3);
}

#[test]
fn section_addresses_from_expressions_stay_put() {
    if !x86_64_host() {
        return;
    }
    let Some(ld) = system_ld() else {
        eprintln!("skipping: no system ld to compare against");
        return;
    };
    // A section whose address an expression gives starts there even when
    // its contents want more alignment: ld pads inside it, aligning the
    // contents against the address, and its sh_addralign says what the
    // address allows.
    let mut t = TestDir::new();
    let obj = t.compile(
        "a.s",
        ".globl main\n.text\nmain: ret\n.section .rodata,\"a\"\n.p2align 3\n.byte 1,2,3\n\
         .data\n.p2align 4\n.byte 4\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for (i, text) in [
        "SECTIONS { . = 0x1000; .text : { *(.text) } .rodata 0x3001 : { *(.rodata) } .data : { *(.data) } }",
        "SECTIONS { . = 0x1000; .text : { *(.text) } . = 0x3004; .data ALIGN(4) : { *(.data) } .rodata : { *(.rodata) } }",
    ]
    .iter()
    .enumerate()
    {
        let script = write_file(&t, &format!("a{i}.ld"), text);
        let ours = t.link_ok(&["-e", "main", "-T", script.to_str().unwrap()]);
        let ours_copy = t.path(&format!("ours{i}"));
        std::fs::rename(&ours, &ours_copy).unwrap();
        let theirs = t.path(&format!("gnu{i}"));
        gnu_ld(ld, &["-e", "main"], &theirs, &script, &obj);
        let headers = |exe: &Path| -> Vec<String> {
            let o = Command::new("readelf").arg("-SW").arg(exe).output().expect("readelf");
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| [".text ", ".rodata ", ".data "].iter().any(|n| l.contains(n)))
                .map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    let at = f.iter().position(|w| w.starts_with('.')).unwrap();
                    // name, address, size, alignment
                    format!("{} {} {} {}", f[at], f[at + 2], f[at + 4], f[f.len() - 1])
                })
                .collect()
        };
        assert_eq!(headers(&ours_copy), headers(&theirs), "{text}");
        let rodata = |exe: &Path| -> Vec<String> {
            let o = Command::new("objdump").args(["-s", "-j", ".rodata"]).arg(exe).output();
            String::from_utf8_lossy(&o.unwrap().stdout)
                .lines()
                .skip_while(|l| !l.starts_with("Contents"))
                .map(str::to_string)
                .collect()
        };
        assert_eq!(rodata(&ours_copy), rodata(&theirs), "{text}");
    }
}

#[test]
fn all_ones_symbols_are_ordinary_values() {
    if !x86_64_host() {
        return;
    }
    // `~0` and `-1` are values like any other: a reference to one is
    // resolved, not reported undefined (they once collided with the marker
    // for deferred undefined symbols).
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".globl _start\n_start:\n movabs $all_ones, %rax\n movabs $minus_one, %rbx\n\
         mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "m.ld",
        "all_ones = ~0; minus_one = -1;\n\
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } }\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    assert_eq!(symbol_value(&exe, "all_ones"), Some(u64::MAX));
    assert_eq!(symbol_value(&exe, "minus_one"), Some(u64::MAX));
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn linker_made_sections_go_where_script_patterns_claim_them() {
    if !elf_x86_64_host() {
        return;
    }
    // ld's own sections are input sections of an internal object, so a
    // script's patterns claim them like any other: here the PLT joins
    // `.text`, the GOTs `.data`, the PLT relocations `.rela.dyn` and the
    // build-id note `.notes`. None keeps a header of its own, and the
    // library still binds and runs.
    let mut t = TestDir::new();
    let lib = t.obj(
        "lib.c",
        "extern int helper(int);\nextern int shared_value;\n\
         int api(int x) { return helper(x) + shared_value; }\n",
        &["-fPIC", "-O1", "-fcf-protection=none"],
    );
    let script = write_file(
        &t,
        "lib.ld",
        "SECTIONS {\n  . = SIZEOF_HEADERS;\n  .hash : { *(.hash) } .gnu.hash : { *(.gnu.hash) }\n\
           .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) }\n\
           .gnu.version : { *(.gnu.version) } .gnu.version_r : { *(.gnu.version_r) }\n\
           .rela.dyn : { *(.rela.*) }\n  .notes : { *(.note.*) }\n\
           . = ALIGN(0x1000);\n  .text : { *(.text*) *(.plt) *(.iplt) }\n\
           . = ALIGN(0x1000);\n  .dynamic : { *(.dynamic) }\n\
           .data : { *(.data*) *(.got) *(.got.plt) *(.igot*) }\n  .bss : { *(.bss*) }\n}\n",
    );
    let so = t.path("libapi.so");
    output_ok(
        Command::new(bald_test_support_base::bald_executable())
            .args([
                "-shared",
                "--build-id=sha1",
                "-T",
                script.to_str().unwrap(),
                "-o",
            ])
            .arg(&so)
            .arg(&lib),
        "bald -shared",
    );
    let headers = readelf_ok(&["-SW"], &so);
    for gone in [
        ".plt",
        ".got",
        ".got.plt",
        ".rela.plt",
        ".note.gnu.build-id",
    ] {
        assert!(
            !headers
                .lines()
                .any(|l| l.split_whitespace().any(|f| f == gone)),
            "{gone} should lie inside another section:\n{headers}"
        );
    }
    // ld types this `.notes` PROGBITS, so `readelf -n` finds no note in
    // it; look for the note's bytes instead: a 4-byte
    // name, a 20-byte SHA-1 and type NT_GNU_BUILD_ID, named "GNU".
    let notes = readelf_ok(&["-x", ".notes"], &so);
    assert!(
        notes.contains("04000000 14000000 03000000 474e5500"),
        "{notes}"
    );
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "#include <stdio.h>\nint api(int);\nint shared_value = 2;\n\
         int helper(int x) { return x * 10; }\nint main(void) { printf(\"%d\\n\", api(4)); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("main");
    output_ok(
        Command::new("cc")
            .arg(&main)
            .arg(&so)
            .arg(format!("-Wl,-rpath,{}", t.path(".").display()))
            .arg("-o")
            .arg(&exe),
        "cc",
    );
    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "42\n");
}

#[test]
fn script_sections_merge_strings_and_constants_like_ld() {
    if !x86_64_host() {
        return;
    }
    // ld merges a class of mergeable inputs (flags, entry size, alignment)
    // in input order into the first of them, wherever the script placed
    // that one: `b.o`'s strings come first in the script but join `a.o`'s.
    // A duplicate string or constant is kept once, and a string ending
    // another becomes its tail. Bytes and symbols are ld's.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start, hello\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\nhello: .asciz \"hello\"\n\
         .asciz \"world\"\n.section .rodata.cst4,\"aM\",@progbits,4\n.long 7\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.compile(
        "b.s",
        ".globl hello2, lo, eight\n.section .rodata.str1.1,\"aMS\",@progbits,1\n\
         hello2: .asciz \"hello\"\nlo: .asciz \"lo\"\n\
         .section .rodata.cst4,\"aM\",@progbits,4\n.long 7\neight: .long 8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "m.ld",
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
           .rodata 0x500000 : { LONG(0x11111111) *b.o(.rodata.str1.1) LONG(0x22222222)\n\
             *a.o(.rodata.*) *b.o(.rodata.cst4) }\n}\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let bin = t.path("rodata.bin");
    output_ok(
        Command::new("objcopy")
            .args(["-O", "binary", "--only-section=.rodata"])
            .arg(&exe)
            .arg(&bin),
        "objcopy",
    );
    let mut want = vec![0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22];
    want.extend_from_slice(b"hello\0world\0");
    want.extend_from_slice(&[7, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(std::fs::read(&bin).unwrap(), want);
    assert_eq!(symbol_value(&exe, "hello"), Some(0x500008));
    assert_eq!(symbol_value(&exe, "hello2"), Some(0x500008));
    assert_eq!(symbol_value(&exe, "lo"), Some(0x50000b));
    assert_eq!(symbol_value(&exe, "eight"), Some(0x500018));
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn a_missing_entry_symbol_falls_back_to_text_like_ld() {
    if !x86_64_host() {
        return;
    }
    // ld does not refuse a link whose entry symbol nothing defines: it
    // starts the program at `.text` and warns, unless the name was only
    // the default `_start` a replacing script displaced. A number is the
    // address itself.
    let mut t = TestDir::new();
    t.compile(
        "n.s",
        ".globl foo\nfoo: ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(&t, "e.ld", "SECTIONS { .text 0x1000 : { *(.text) } }\n");
    let entry = |exe: &Path| {
        readelf_stdout(&["-h"], exe)
            .lines()
            .find_map(|l| l.trim().strip_prefix("Entry point address:"))
            .map(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap())
    };
    let (exe, out) = t.link(&["-T", script.to_str().unwrap()]);
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("warning"));
    assert_eq!(entry(&exe), Some(0x1000));
    let (exe, out) = t.link(&["-T", script.to_str().unwrap(), "--entry=nope"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("cannot find entry symbol nope; defaulting to 0000000000001000")
    );
    assert_eq!(entry(&exe), Some(0x1000));
    let (exe, out) = t.link(&["-T", script.to_str().unwrap(), "-e", "0x1234"]);
    assert!(out.status.success());
    assert_eq!(entry(&exe), Some(0x1234));
    let (_, out) = t.link(&[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot find entry symbol _start"));
}

#[test]
fn a_replacing_script_gets_eh_frame_hdr_only_when_asked() {
    if !x86_64_host() {
        return;
    }
    // ld builds `.eh_frame_hdr` only under `--eh-frame-hdr` (which gcc
    // passes for dynamic links); a script laying out a ROM image would
    // otherwise gain a section it never asked for.
    let mut t = TestDir::new();
    t.compile(
        "s.s",
        ".globl _start\n_start: .cfi_startproc\n mov $60, %eax\n xor %edi, %edi\n\
         syscall\n .cfi_endproc\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "s.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .eh_frame : { KEEP(*(.eh_frame)) } }\n",
    );
    let has_hdr = |exe: &Path| readelf_stdout(&["-SW"], exe).contains(".eh_frame_hdr");
    assert!(!has_hdr(&t.link_ok(&["-T", script.to_str().unwrap()])));
    let asked = t.link_ok(&["-T", script.to_str().unwrap(), "--eh-frame-hdr"]);
    assert!(has_hdr(&asked));
    assert!(readelf_stdout(&["-lW"], &asked).contains("GNU_EH_FRAME"));
}

#[test]
fn a_script_ahead_of_its_inputs_loads_the_files_it_names_first() {
    if !x86_64_host() {
        return;
    }
    // ld loads inputs as its statement walk meets them: with `-T` ahead of
    // `a.o b.o`, the spec naming `b.o` loads it first, and `*(.data)` then
    // takes `b.o`'s before `a.o`'s. After the inputs, the script changes
    // nothing. Both orders are ld's.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .data\n.long 0xa\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.compile(
        "b.s",
        ".text\nnop\n.data\n.long 0xb\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    write_file(
        &t,
        "s.ld",
        "SECTIONS { .text 0x400000 : { b.o(.text) *(.text) } .data : { *(.data) } }\n",
    );
    let data = |args: &[&str]| {
        output_ok(
            Command::new(bald_test_support_base::bald_executable())
                .current_dir(t.path("."))
                .args(args),
            "bald",
        );
        output_ok(
            Command::new("objcopy").current_dir(t.path(".")).args([
                "-O",
                "binary",
                "--only-section=.data",
                "out",
                "data.bin",
            ]),
            "objcopy",
        );
        std::fs::read(t.path("data.bin")).unwrap()
    };
    assert_eq!(
        data(&["-T", "s.ld", "-o", "out", "a.o", "b.o"]),
        [0xb, 0, 0, 0, 0xa, 0, 0, 0]
    );
    assert_eq!(
        data(&["-o", "out", "a.o", "b.o", "-T", "s.ld"]),
        [0xa, 0, 0, 0, 0xb, 0, 0, 0]
    );
}

#[test]
fn a_script_loads_the_files_it_names_that_the_command_line_does_not() {
    if !x86_64_host() {
        return;
    }
    // ld loads a file an input spec names literally even when the command
    // line never gives it, looking for it as named and then in each -L
    // directory.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: call b_sym\n call c_sym\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.compile(
        "b.s",
        ".section .text.b,\"ax\"\n.globl b_sym\nb_sym: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.compile(
        "c.s",
        ".section .text.c,\"ax\"\n.globl c_sym\nc_sym: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    std::fs::create_dir_all(t.path("lib")).unwrap();
    std::fs::rename(t.path("c.o"), t.path("lib/c.o")).unwrap();
    write_file(
        &t,
        "s.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .b : { b.o(.text.*) } \
         .c : { c.o(.text.*) } }\n",
    );
    output_ok(
        Command::new(bald_test_support_base::bald_executable())
            .current_dir(t.path("."))
            .args(["-T", "s.ld", "-Llib", "-o", "out", "a.o"]),
        "bald",
    );
    let secs = section_table(&t.path("out"));
    assert_eq!(
        symbol_value(&t.path("out"), "b_sym"),
        Some(find(&secs, ".b").1)
    );
    assert_eq!(
        symbol_value(&t.path("out"), "c_sym"),
        Some(find(&secs, ".c").1)
    );
    // A c.o created as named now comes first in the search: a cached relink
    // must find it as a fresh link does, not keep lib/c.o.
    t.compile(
        "c.s",
        ".section .text.c,\"ax\"\n.globl c_sym\nc_sym: nop\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    output_ok(
        Command::new(bald_test_support_base::bald_executable())
            .current_dir(t.path("."))
            .args(["-T", "s.ld", "-Llib", "-o", "out", "a.o"]),
        "bald",
    );
    assert_eq!(find(&section_table(&t.path("out")), ".c").2, 2);
}

#[test]
fn archive_member_patterns_match_thin_members_by_their_path() {
    if !x86_64_host() {
        return;
    }
    // ld knows a thin archive's member by the path it opens it by, the
    // archive's directory joined to the stored name, and an
    // `archive:member` pattern matches that; a regular archive's member is
    // matched by its stored name. Each expectation is ld's.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: call f\n call g\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for name in ["f", "g"] {
        t.compile(
            &format!("{name}.s"),
            &format!(
                ".section .text.{name},\"ax\"\n.globl {name}\n{name}: ret\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
    }
    std::fs::create_dir_all(t.path("sub/deep")).unwrap();
    std::fs::rename(t.path("f.o"), t.path("sub/deep/f.o")).unwrap();
    std::fs::rename(t.path("g.o"), t.path("sub/g.o")).unwrap();
    output_ok(
        Command::new("ar")
            .current_dir(t.path("sub"))
            .args(["rcT", "libt.a", "deep/f.o"]),
        "ar",
    );
    output_ok(
        Command::new("ar")
            .current_dir(t.path("."))
            .args(["rc", "sub/libr.a", "sub/g.o"]),
        "ar",
    );
    for (pattern, symbol, matched) in [
        ("*libt.a:sub/deep/f.o", "f", true),
        ("*libt.a:*/deep/f.o", "f", true),
        ("*libt.a:deep/f.o", "f", false),
        ("*libr.a:g.o", "g", true),
        ("*libr.a:sub/g.o", "g", false),
    ] {
        write_file(
            &t,
            "s.ld",
            format!(
                "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .t : {{ {pattern}(.text.*) }} \
                 .o : {{ *(.text.*) }} }}\n"
            ),
        );
        output_ok(
            Command::new(bald_test_support_base::bald_executable())
                .current_dir(t.path("."))
                .args(["-T", "s.ld", "-o", "out", "a.o", "sub/libt.a", "sub/libr.a"]),
            "bald",
        );
        let secs = section_table(&t.path("out"));
        let in_t = secs.iter().find(|s| s.0 == ".t").map(|s| s.1);
        assert_eq!(
            in_t.is_some() && symbol_value(&t.path("out"), symbol) == in_t,
            matched,
            "{pattern}: {secs:?}"
        );
    }
}

#[test]
fn orphans_and_code_sections_merge_like_ld() {
    if !x86_64_host() {
        return;
    }
    // ld merges an orphan's mergeable inputs, and those a script puts in
    // code, as it merges any others: duplicates once, tails shared.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n_start: ret\n.section .text.str,\"axMS\",@progbits,1\n\
         .asciz \"hi\"\n.asciz \"there\"\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"hello\"\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    t.compile(
        "b.s",
        ".section .text.str,\"axMS\",@progbits,1\n.asciz \"there\"\n.asciz \"i\"\n\
         .section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"hello\"\n.asciz \"lo\"\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "s.ld",
        "SECTIONS { .text 0x400000 : { *(.text) *(.text.str) } }\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let bytes = |section: &str| {
        let bin = t.path("section.bin");
        output_ok(
            Command::new("objcopy")
                .args(["-O", "binary", &format!("--only-section={section}")])
                .arg(&exe)
                .arg(&bin),
            "objcopy",
        );
        std::fs::read(&bin).unwrap()
    };
    assert_eq!(bytes(".text"), b"\xc3hi\0there\0");
    assert_eq!(bytes(".rodata.str1.1"), b"hello\0");
}

#[test]
fn an_empty_section_at_a_fixed_address_leaves_the_location_counter() {
    if !x86_64_host() {
        return;
    }
    // ld advances its memory cursor past allocated sections only: one that
    // holds nothing but an `ALIGN` adding no bytes keeps its address, but
    // the next section follows `.text`.
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "q.ld",
        "SECTIONS { .text 0x1000 : { *(.text) } .rodata 0x10000 : { . = ALIGN(32); y = .; }\n\
         .ro2 : { BYTE(1) } }\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
    let secs = section_table(&exe);
    let addr = |name: &str| secs.iter().find(|s| s.0 == name).map(|s| s.1);
    assert_eq!(addr(".rodata"), Some(0x10000));
    assert_eq!(addr(".ro2"), Some(0x1001));
    assert_eq!(symbol_value(&exe, "y"), Some(0x10000));
}

#[test]
fn debug_references_to_discarded_sections_are_cleared_like_ld() {
    if !x86_64_host() {
        return;
    }
    // ld clears a debug section's reference to a section the script
    // discards (the kernel discards `.discard.*`): 0, or 1 in
    // `.debug_ranges` and `.debug_loc` (lld) so a list does not end early, and its
    // `--emit-relocs` record becomes NONE. Live references are untouched.
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".globl _start\n.text\n_start: ret\n\
         .section .discard.me,\"a\",@progbits\nx: .quad 1\n.quad 2\n\
         .section .debug_info,\"\",@progbits\n.quad .discard.me+8\n.quad x+8\n.quad _start+1\n\
         .section .debug_ranges,\"\",@progbits\n.quad .discard.me+8\n\
         .section .debug_loc,\"\",@progbits\n.quad .discard.me+8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "s.ld",
        "SECTIONS { .text 0x1000 : { *(.text) } /DISCARD/ : { *(.discard.*) } }\n",
    );
    let exe = t.link_ok(&["-T", script.to_str().unwrap(), "--emit-relocs"]);
    let dump = |section: &str| {
        let bin = t.path("dump.bin");
        output_ok(
            Command::new("objcopy")
                .arg(format!("--dump-section={section}={}", bin.display()))
                .arg(&exe)
                .arg(t.path("scratch.o")),
            "objcopy",
        );
        std::fs::read(&bin).unwrap()
    };
    let mut info = vec![0u8; 16];
    info.extend_from_slice(&0x1001u64.to_le_bytes());
    assert_eq!(dump(".debug_info"), info);
    assert_eq!(dump(".debug_ranges"), 1u64.to_le_bytes());
    assert_eq!(dump(".debug_loc"), 1u64.to_le_bytes());
    let relocs = readelf_stdout(&["-rW"], &exe);
    let none = relocs
        .lines()
        .filter(|l| l.contains("R_X86_64_NONE"))
        .count();
    assert_eq!(none, 4, "{relocs}");
}

#[test]
fn headers_and_load_addresses_are_checked_like_ld() {
    if !x86_64_host() {
        return;
    }
    // With the headers in the first segment, the first section sits at the
    // first file offset past them that its address allows, and the segment
    // starts that far below both its addresses: ld refuses a segment that
    // would start below 0, and so does bald (which once put the section at
    // offset 0, under the ELF header). Overlapping load addresses are ld's
    // error too, even where the run addresses are apart.
    let mut t = TestDir::new();
    t.compile(
        "o.s",
        ".globl _start\n.text\n_start: ret\n.data\n.byte 2\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let memory = |rom: &str| {
        format!(
            "MEMORY {{ rom (rx) : ORIGIN = {rom}, LENGTH = 64K  ram (rw!x) : ORIGIN = 0x80000, LENGTH = 64K }}\n\
             SECTIONS {{ .data : {{ *(.data) }} >ram AT>rom .text : {{ *(.text) }} >rom }}\n"
        )
    };
    let link = |name: &str, script: &str| {
        let path = write_file(&t, name, script);
        t.link(&["-z", "max-page-size=0x10000", "-T", path.to_str().unwrap()])
    };
    let (_, out) = link("tight.ld", &memory("0x1000"));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not enough room for program headers"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (exe, out) = link("roomy.ld", &memory("0x21000"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first_load = readelf_stdout(&["-lW"], &exe)
        .lines()
        .find(|l| l.trim_start().starts_with("LOAD"))
        .map(|l| l.split_whitespace().take(4).collect::<Vec<_>>().join(" "))
        .unwrap();
    assert_eq!(
        first_load,
        "LOAD 0x000000 0x0000000000070000 0x0000000000011000"
    );
    let (_, out) = link(
        "overlap.ld",
        "MEMORY { rom : ORIGIN = 0x1000, LENGTH = 4K  ram : ORIGIN = 0x8004, LENGTH = 4K }\n\
         SECTIONS { .text : { *(.text) } >rom .data : AT(0x1000) { *(.data) } >ram }\n",
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(
            "section .data LMA [0000000000001000,0000000000001000] overlaps section .text LMA"
        ),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn implicit_script_assignments_define_absolute_symbols_like_ld() {
    if !x86_64_host() {
        return;
    }
    // A linker script given as an input, not with -T, adds its assignments
    // to the link as ld does: glibc's tests give a shared library an
    // absolute symbol this way, the last assignment to a name winning.
    let mut t = TestDir::new();
    t.compile(
        "use.s",
        ".globl _start\n_start: movabs $absolute, %rax\n mov $60, %eax\n xor %edi, %edi\n\
         syscall\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write_file(
        &t,
        "abs.lds",
        "/* values */\n\"absolute\" = 0x55aa;\nabsolute = 0x1234 + 1;\n",
    );
    let exe = t.link_ok(&[script.to_str().unwrap()]);
    assert_eq!(symbol_value(&exe, "absolute"), Some(0x1235));
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// Relinking over an existing output reuses its file: every byte no writer
/// stores must still read as in a fresh link. A script that nests `.got.plt`
/// in `.data` and `.plt` in `.text` left the old file's bytes in the
/// reserved `.got.plt` words and zeros (not no-ops) before the nested `.plt`.
#[test]
fn relinking_over_garbage_matches_a_fresh_link_with_nested_sections() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let Ok(verbose) = Command::new("ld").arg("--verbose").output() else {
        eprintln!("skipping: no GNU ld for its default script");
        return;
    };
    let verbose = String::from_utf8_lossy(&verbose.stdout);
    let Some(script) = verbose
        .split("==================================================")
        .nth(1)
    else {
        eprintln!("skipping: ld --verbose printed no script");
        return;
    };
    let script = script
        .replace("  .plt            : { *(.plt) *(.iplt) }\n", "")
        .replace(
            "    *(.text .stub .text.* .gnu.linkonce.t.*)",
            "    *(.plt) *(.iplt)\n    *(.text .stub .text.* .gnu.linkonce.t.*)",
        )
        .replace("  .got            : { *(.got) *(.igot) }\n", "")
        .replace("  .got.plt        : { *(.got.plt) *(.igot.plt) }\n", "")
        .replace(
            "    *(.data .data.* .gnu.linkonce.d.*)",
            "    *(.data .data.* .gnu.linkonce.d.*)\n    *(.got) *(.igot) *(.got.plt) *(.igot.plt)",
        );
    let script_path = write_file(&t, "nested.ld", &script);
    let src = write_file(
        &t,
        "p.c",
        "#include <stdio.h>\n#include <stdlib.h>\n\
         int main(int c, char **v){puts(v[0]); printf(\"%d\\n\", c); return abs(-c) - c;}\n",
    );
    let exe = t.path("p.out");
    let link = || {
        let out = driver(&t, "gcc")
            .env("BALD_CACHE", "0")
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg(format!("-Wl,-T,{}", script_path.display()))
            .output()
            .unwrap();
        assert_success(&out);
        std::fs::read(&exe).unwrap()
    };
    let fresh = link();
    for len in [fresh.len(), fresh.len() + 8192, fresh.len() / 2] {
        let garbage: Vec<u8> = (0..len).map(|i| ((i * 167) ^ (i >> 8)) as u8 | 1).collect();
        std::fs::write(&exe, garbage).unwrap();
        assert!(
            link() == fresh,
            "relinking over {len} garbage bytes changed the output"
        );
    }
    let sections = readelf_ok(&["-SW"], &exe);
    assert!(!sections.contains(" .got.plt "), "{sections}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// An implicit script's other commands apply as ld applies them: ENTRY
/// names the entry, EXTERN pulls an archive member as `-u` does,
/// SEARCH_DIR finds a library the same script names, OUTPUT_FORMAT and
/// OUTPUT_ARCH are accepted, PROVIDE defines only what the link references,
/// and an assignment may read the link's symbols.
#[test]
fn implicit_script_commands_apply_like_ld() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let stack = ".section .note.GNU-stack,\"\",@progbits\n";
    t.compile(
        "main.s",
        &format!(
            ".globl _start, go\n_start: ud2\ngo: mov $60, %eax\n xor %edi, %edi\n syscall\n\
             .data\n.quad wanted\n.quad derived\n{stack}"
        ),
        &[],
    );
    let pulled = t.obj(
        "pulled.s",
        &format!(".globl pulled\npulled: ret\n{stack}"),
        &[],
    );
    t.archive("libpull.a", &[&pulled], "rc");
    let found = t.obj(
        "found.s",
        &format!(".globl found\nfound: ret\n{stack}"),
        &[],
    );
    let dir = t.path("dir");
    std::fs::create_dir(&dir).unwrap();
    output_ok(
        Command::new("ar")
            .arg("rc")
            .arg(dir.join("libfound.a"))
            .arg(&found),
        "ar",
    );
    let script = write_file(
        &t,
        "commands.ld",
        format!(
            "OUTPUT_FORMAT(\"elf64-x86-64\") OUTPUT_ARCH(i386:x86-64)\nENTRY(go)\n\
             EXTERN(pulled found)\nSEARCH_DIR({})\nINPUT(-lfound)\n\
             PROVIDE(wanted = 0x77);\nPROVIDE(unwanted = 1);\nderived = pulled + 1;\n",
            dir.display()
        ),
    );
    let format = write_file(&t, "format.ld", "OUTPUT_FORMAT(elf64-x86-64)\n");
    let exe = t.link_ok(&[script.to_str().unwrap(), format.to_str().unwrap()]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let pulled = symbol_value(&exe, "pulled").expect("EXTERN pulled the member");
    assert!(symbol_value(&exe, "found").is_some());
    assert_eq!(symbol_value(&exe, "wanted"), Some(0x77));
    assert_eq!(symbol_value(&exe, "unwanted"), None);
    assert_eq!(symbol_value(&exe, "derived"), Some(pulled + 1));
}

/// An implicit script may `INCLUDE` another, found next to it or in a `-L`
/// directory, as GNU ld reads it; editing the included file relinks.
#[test]
fn implicit_script_includes_files() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".globl _start\n_start: ret\n.data\n.quad near, far\n",
        &[],
    );
    let dir = t.path("inc");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("far.ld"), "far = 0x200;\n").unwrap();
    let near = write_file(&t, "near.ld", "near = 0x100;\n");
    let script = write_file(&t, "top.ld", "INCLUDE near.ld\nINCLUDE far.ld\n");
    // As in GNU ld, INCLUDE searches the working directory and the -L path,
    // not the including script's directory.
    let near_arg = format!("-L{}", t.path(".").display());
    let dir_arg = format!("-L{}", dir.display());
    let args = [
        near_arg.as_str(),
        dir_arg.as_str(),
        script.to_str().unwrap(),
    ];
    let exe = t.link_ok(&args);
    assert_eq!(symbol_value(&exe, "near"), Some(0x100));
    assert_eq!(symbol_value(&exe, "far"), Some(0x200));
    std::fs::write(&near, "near = 0x300;\n").unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(symbol_value(&exe, "near"), Some(0x300));
}

/// In a PIE, code may reach an implicit script's absolute symbol relative
/// to the PC, as it may a `-T` script's or a `--defsym`'s: ld and lld
/// accept it.
#[test]
fn implicit_script_absolutes_are_script_symbols_in_pie() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "p.s",
        ".globl _start\n_start: call ext\n leaq ext2(%rip), %rax\n",
        &[],
    );
    let script = write_file(&t, "abs.ld", "ext = 0x1234; ext2 = 0x2000;\n");
    let exe = t.link_ok(&["-pie", script.to_str().unwrap()]);
    assert_eq!(symbol_value(&exe, "ext2"), Some(0x2000));
}

#[test]
fn unmatched_overwrite_sections_use_lld_orphan_positions_and_replay_their_bodies() {
    if !x86_64_host() {
        return;
    }
    for (index, (extra_flags, prefix, sections, description)) in [
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; image_begin = .; .text ALIGN(0x1000) : { *(.text) } text_end = .; .rodata ALIGN(0x1000) : { *(.rodata) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) } image_end = .;", ".new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("aw", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .rodata ALIGN(0x1000) : { *(.rodata) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : ALIGN(8) { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new 0x500000 : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 1M }", ". = ORIGIN(ram); .text ALIGN(0x1000) : { *(.text) } >ram .rodata ALIGN(0x1000) : { *(.rodata) } >ram .data ALIGN(0x1000) : { *(.data) } >ram .bss : { *(.bss) } >ram", ".new : { begin = .; *(.extra) BYTE(9) end = .; } >ram"),
        ("a", "PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6); }", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } :text .rodata ALIGN(0x1000) : { *(.rodata) } :text .data ALIGN(0x1000) : { *(.data) } :data .bss : { *(.bss) } :data", ".new : { begin = .; *(.extra) BYTE(9) end = .; } :text"),
        ("", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new (INFO) : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : { begin = .; *(.extra) BYTE(9) end = .; } .other : { BYTE(7) } .empty : { assigned = .; }"),
        ("a", "PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6); }", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } :text .rodata ALIGN(0x1000) : { *(.rodata) } :text .data ALIGN(0x1000) : { *(.data) } :data .bss : { *(.bss) } :data", ".new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : { BYTE(99) } .new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text .extra) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".empty : { assigned = .; } .new : { begin = .; *(.extra) BYTE(9) end = .; }"),
        ("a", "", ". = 0x400000; .text ALIGN(0x1000) : { *(.text) } .data ALIGN(0x1000) : { *(.data) } .bss : { *(.bss) }", ".new : { begin = .; *(.extra) BYTE(9) end = .; } .empty (INFO) : { assigned = .; }"),
    ].into_iter().enumerate() {
        let mut t = TestDir::new();
        let object = t.compile("orphan.s", &format!(
            ".globl _start\n.text\n_start:\n cmpb $1, begin(%rip)\n jne 1f\n cmpb $9, begin+3(%rip)\n jne 1f\n xor %edi,%edi\n jmp 2f\n1: mov $1,%edi\n2: mov $60,%eax\n syscall\n.section .extra,\"{extra_flags}\"\n.byte 1,2,3\n.section .rodata,\"a\"\n.byte 5\n.data\n.byte 4\n.bss\n.space 8\n"), &[]);
        let script = write_file(&t, "orphan.ld", format!("{prefix}\nSECTIONS {{ {sections} }}\nOVERWRITE_SECTIONS {{ {description} }}\n"));
        let bald = link_as_ld_lld(&t, &["-T", script.to_str().unwrap()]);
        let reference = t.path("lld");
        output_ok(reference_lld(Flavor::LdLld).arg("-T").arg(&script).arg(&object).arg("-o").arg(&reference), "lld unmatched overwrite");
        // Compare physical order, size and relative addresses independently
        // of program-header layout.
        let layout = |path: &Path| {
            let rows = allocated(path);
            let base = rows.first().map_or(0, |r| r.1);
            rows.into_iter().map(|(name, addr, size)| (name, addr - base, size)).collect::<Vec<_>>()
        };
        assert_eq!(layout(&bald), layout(&reference), "case {index}: {description}");
        let start = symbol_value(&bald, "begin").unwrap();
        assert_eq!(Some(start), symbol_value(&reference, "begin"), "case {index}");
        assert_eq!(symbol_value(&bald, "end"), Some(start + 4));
        for name in ["image_begin", "text_end", "image_end", "assigned"] {
            assert_eq!(symbol_value(&bald, name), symbol_value(&reference, name), "case {index}: {name}");
        }
        assert_eq!(find(&section_table(&bald), ".new").2, 4);
        if !extra_flags.is_empty() {
            assert_eq!(run(&bald).status.code(), Some(0), "case {index}");
            assert_eq!(run(&reference).status.code(), Some(0), "lld case {index}");
        }
    }
}

fn contents(exe: &Path, section: &str) -> String {
    let output = Command::new("objdump")
        .args(["-s", "-j", section])
        .arg(exe)
        .output()
        .expect("objdump");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip_while(|line| !line.contains("Contents of section"))
        .map(|line| {
            line.split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn implicit_script_promotes_shared_defsym_chains_in_dependency_order() {
    if !x86_64_host() {
        return;
    }
    for count in [1, 64, 512] {
        let mut t = TestDir::new();
        t.compile("read.s", ".globl _start\n_start: mov $readback,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
        let mut text = String::from("root = 42;\nreadback = a0;\n");
        for i in 0..count {
            text.push_str(&format!("ASSERT(a{i} == 42, \"alias mismatch\");\n"));
        }
        let script = write_file(&t, "aliases.lds", &text);
        let mut args: Vec<String> = (0..count)
            .map(|i| {
                let target = if i + 1 == count {
                    "root".into()
                } else {
                    format!("a{}", i + 1)
                };
                format!("--defsym=a{i}={target}")
            })
            .collect();
        args.push(script.to_str().unwrap().into());
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        let image = t.link_ok(&refs);
        assert_eq!(symbol_value(&image, "a0"), Some(42));
        assert_eq!(symbol_value(&image, &format!("a{}", count - 1)), Some(42));
        assert_eq!(run(&image).status.code(), Some(42));
    }
}

#[test]
fn long_comments_preserve_implicit_and_explicit_script_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("comment.s", ".text\n.globl _start\n_start: mov $comment_value,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for pattern in ["x", "*", "*x/x"] {
        let text = format!(
            "/*{}*/\ncomment_value = 42;\n",
            pattern.repeat(65536 / pattern.len())
        );
        let script = write_file(&t, "long-comments.lds", &text);
        for args in [
            vec![script.to_str().unwrap()],
            vec!["-T", script.to_str().unwrap()],
        ] {
            let image = t.link_ok(&args);
            assert_eq!(symbol_value(&image, "comment_value"), Some(42));
            assert_eq!(run(&image).status.code(), Some(42));
        }
    }
    let script = write_file(&t, "unclosed.lds", format!(" /*{}", "x".repeat(65536)));
    let (_, output) = t.link(&["-T", script.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unclosed comment"));
}

#[test]
fn memory_regions_keep_contiguous_origins_in_real_links() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile("memory-cache.s", ".text\n.globl _start\n_start: mov $42,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for count in [2, 32, 512] {
        let mut text = String::from("MEMORY { R0 : ORIGIN = 0x200000, LENGTH = 0x1000\n");
        for i in 1..count {
            text.push_str(&format!(
                "R{i} : ORIGIN = ORIGIN(R{}) + LENGTH(R{}), LENGTH = 0x1000\n",
                i - 1,
                i - 1
            ));
        }
        text.push_str(&format!("}}\nSECTIONS {{ .text : {{ placed = .; *(.text) }} >R{} /DISCARD/ : {{ *(.note.GNU-stack) }} }}\nregion_end = ORIGIN(R{}) + LENGTH(R{});\n",count-1,count-1,count-1));
        let script = write_file(&t, "memory-cache.ld", &text);
        let image = t.link_ok(&["-T", script.to_str().unwrap()]);
        let expected = 0x200000 + (count as u64 - 1) * 0x1000;
        assert_eq!(symbol_value(&image, "placed"), Some(expected));
        assert_eq!(symbol_value(&image, "region_end"), Some(expected + 0x1000));
        assert_eq!(run(&image).status.code(), Some(42));
        if let Some(ld) = system_ld() {
            let theirs = t.path("memory-cache-gnu.out");
            gnu_ld(ld, &[], &theirs, &script, &object);
            assert_eq!(symbol_value(&theirs, "placed"), Some(expected));
            assert_eq!(symbol_value(&theirs, "region_end"), Some(expected + 0x1000));
            assert_eq!(run(&theirs).status.code(), Some(42));
        }
    }
}

/// The LOADs of `exe` as (p_vaddr, flags), flags as readelf spells them
/// with the blanks dropped (`RE`, `RWE`).
fn load_flags(exe: &Path) -> Vec<(String, String)> {
    loads(exe)
        .iter()
        .map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = (f[6..f.len() - 1].iter())
                .filter(|w| w.chars().all(|c| matches!(c, 'R' | 'W' | 'E')))
                .copied()
                .collect();
            (f[2].to_owned(), flags)
        })
        .collect()
}

/// Run as ld.lld, a script layout ends a LOAD where the permissions change
/// (lld's `createPhdrs`), not only where GNU ld's page rules end one: with
/// `-z noseparate-code` and code a page after data, bald made one RWE LOAD
/// of data, code and read-only data where lld makes RW, R E and R ones, and
/// put read-only data on its own page into the code's R E LOAD where lld
/// gives it an R one (one R E LOAD for both under `--no-rosegment`). Run as
/// ld, bald keeps GNU ld's segments, RWE ones included.
#[test]
fn lld_script_layout_ends_a_load_where_the_permissions_change() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "o.s",
        ".text\n.globl _start\n_start: mov $60, %eax\nmov $7, %edi\nsyscall\n\
         .section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n",
        &[],
    );
    let data_first = write_file(
        &t,
        "data-first.ld",
        "SECTIONS { .data 0x400000 : { *(.data) } .text 0x401000 : { *(.text) }\n\
         .rodata 0x402000 : { *(.rodata) } }\n",
    );
    let text_first = write_file(
        &t,
        "text-first.ld",
        "SECTIONS { .text 0x400000 : { *(.text) } .rodata 0x401000 : { *(.rodata) }\n\
         .data 0x402000 : { *(.data) } }\n",
    );
    let segments = |list: &[(&str, &str)]| -> Vec<(String, String)> {
        (list.iter())
            .map(|&(vaddr, flags)| (format!("0x{vaddr:0>16}"), flags.to_owned()))
            .collect()
    };
    type Loads<'a> = &'a [(&'a str, &'a str)];
    let cases: [(&Path, &[&str], Loads<'_>, Loads<'_>); 3] = [
        (
            &data_first,
            &[],
            &[("400000", "RW"), ("401000", "RE"), ("402000", "R")],
            &[("400000", "RWE")],
        ),
        (
            &text_first,
            &[],
            &[("400000", "RE"), ("401000", "R"), ("402000", "RW")],
            &[("400000", "RE"), ("402000", "RW")],
        ),
        (
            &text_first,
            &["--no-rosegment"],
            &[("400000", "RE"), ("402000", "RW")],
            &[("400000", "RE"), ("402000", "RW")],
        ),
    ];
    for (script, extra, lld_loads, gnu_loads) in cases {
        let mut args = vec!["-z", "noseparate-code", "-T", script.to_str().unwrap()];
        args.extend_from_slice(extra);
        let ours = link_as_ld_lld(&t, &args);
        assert_eq!(
            load_flags(&ours),
            segments(lld_loads),
            "{script:?} {extra:?}"
        );
        assert_eq!(run(&ours).status.code(), Some(7), "{script:?} {extra:?}");
        let theirs = t.path("lld.out");
        output_ok(
            reference_lld(Flavor::LdLld)
                .args(&args)
                .arg(&obj)
                .arg("-o")
                .arg(&theirs),
            "ld.lld",
        );
        assert_eq!(
            load_flags(&theirs),
            segments(lld_loads),
            "lld {script:?} {extra:?}"
        );
        if !extra.is_empty() {
            continue;
        }
        let (gnu_ours, out) = t.link(&args);
        assert_success(&out);
        assert_eq!(load_flags(&gnu_ours), segments(gnu_loads), "ld {script:?}");
        if let Some(ld) = system_ld() {
            let theirs = t.path("gnu.out");
            gnu_ld(ld, &["-z", "noseparate-code"], &theirs, script, &obj);
            assert_eq!(
                load_flags(&theirs),
                segments(gnu_loads),
                "GNU ld {script:?}"
            );
        }
    }
}

/// Sections of other permissions on one page stay in one LOAD run as
/// ld.lld, as in GNU ld: lld gives each its own LOAD there, but glibc's
/// loader refuses LOADs that share a page, and the kernel maps the page once
/// with the later LOAD's permissions, so lld's image of code then data
/// faults at its first instruction. Code and data make one RWE LOAD; data
/// sharing read-only data's page makes that LOAD RW, leaving the code's R E.
#[test]
fn lld_script_layout_keeps_sections_on_one_page_in_one_load() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "o.s",
        ".text\n.globl _start\n_start: mov $60, %eax\nmov $7, %edi\nsyscall\n\
         .section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n",
        &[],
    );
    for (i, (body, expected)) in [
        (
            ".text 0x400000 : { *(.text) } .data : { *(.data) } .rodata 0x402000 : { *(.rodata) }",
            &[("400000", "RWE"), ("402000", "R")][..],
        ),
        (
            ".text 0x400000 : { *(.text) } .rodata 0x401000 : { *(.rodata) } .data : { *(.data) }",
            &[("400000", "RE"), ("401000", "RW")][..],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_file(&t, &format!("s{i}.ld"), format!("SECTIONS {{ {body} }}\n"));
        let ours = link_as_ld_lld(
            &t,
            &["-z", "noseparate-code", "-T", script.to_str().unwrap()],
        );
        let expected: Vec<(String, String)> = (expected.iter())
            .map(|&(vaddr, flags)| (format!("0x{vaddr:0>16}"), flags.to_owned()))
            .collect();
        assert_eq!(load_flags(&ours), expected, "{body}");
        assert_eq!(run(&ours).status.code(), Some(7), "{body}");
    }
}
