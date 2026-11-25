#![cfg(target_os = "linux")]
//! Round-40 audit: architecture and layout parts of the 75540d91e and
//! ca4468abb repairs (PowerPC save/restore helper copies, partial-link
//! section naming, removed empty `INSERT` outputs in the built-in layout).

use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::{Command, Output};

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn run(command: &mut Command, context: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn symbol(dir: &Path, image: &str, name: &str) -> u64 {
    let output = run(Command::new("nm").current_dir(dir).arg(image), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {image}"))
}

/// `(p_vaddr, p_memsz, writable, executable)` of each `PT_LOAD`.
fn loads(dir: &Path, image: &str) -> Vec<(u64, u64, bool, bool)> {
    let output = run(Command::new("readelf").current_dir(dir).args(["-lW", image]), "readelf");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD "))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
            let flags = fields[6..fields.len() - 1].concat();
            (hex(fields[2]), hex(fields[5]), flags.contains('W'), flags.contains('E'))
        })
        .collect()
}

fn compile(dir: &Path, source: &str) {
    std::fs::write(dir.join("f.c"), source).unwrap();
    run(
        Command::new("gcc").current_dir(dir).args([
            "-O1",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-c",
            "f.c",
            "-o",
            "f.o",
        ]),
        "gcc -c",
    );
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
}

/// Severity: wrong-output. Input: compiler-generated (a C table whose
/// start marker is a zero-length array in its own section, placed by an
/// `INSERT BEFORE .data` script, as projects add custom tables to the
/// default layout).
/// Rule: GNU ld 2.44 removes an `INSERT`ed output section that ends up
/// empty (no bytes, no `KEEP`, no assignment) without moving `.`, wherever
/// it is inserted: with
/// `SECTIONS { .hooks : ALIGN(0x10000) { *(.hooks) } } INSERT BEFORE .data;`
/// and an empty `.hooks`, `.data` stays at 0x402000 (`counter`), `.bss`
/// right after it, and only the label `hooks_start` reads 0x410000.
/// ca4468abb fixed this for `INSERT AFTER .data`
/// (audit37_misc::gnu_insert_of_an_empty_aligned_label_section_does_not_move_bss,
/// which passes): there the removed section sits inside the RW segment, so
/// its alignment only fed the segment's widest alignment, which the repair
/// now ignores (`insert_contract::packing_alignment`). Inserted before
/// `.data` the removed section is the first section of the RW segment and
/// bald still aligns the segment start to it (`align_first` in
/// `crates/bald-layout-builtin-segments/src/lib.rs` uses
/// `outsecs[order[seg.first]].align`): `.data`/`counter` move to 0x410000
/// and `.bss` with them. The same happens in a hosted `-pie` link
/// (`.init_array` .. `.bss` move from 0x3db8 to 0xfda0).
/// Consequence: every data address differs from GNU ld's and the image
/// grows a 56 KiB hole.
#[test]
fn gnu_insert_before_data_of_an_empty_aligned_label_section_does_not_move_data() {
    for tool in ["gcc", "nm", "readelf"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    compile(
        dir,
        "__attribute__((section(\".hooks\"), used)) const char hooks_start[0];\n\
         int counter = 1;\nchar buffer[64];\n\
         void _start(void) { for (;;) buffer[counter]++; }\n",
    );
    std::fs::write(dir.join("h.ld"), "SECTIONS { .hooks : ALIGN(0x10000) { *(.hooks) } } INSERT BEFORE .data;\n")
        .unwrap();
    let link = ["-static", "-T", "h.ld", "f.o", "-o"];
    run(Command::new(dir.join("ld")).current_dir(dir).args(link).arg("bald.out"), "bald ld");
    let hooks = symbol(dir, "bald.out", "hooks_start");
    let counter = symbol(dir, "bald.out", "counter");
    let buffer = symbol(dir, "bald.out", "buffer");
    if Path::new(GNU_LD).exists() {
        run(Command::new(GNU_LD).current_dir(dir).args(link).arg("gnu.out"), "GNU ld 2.44");
        assert_eq!(
            (counter, buffer),
            (symbol(dir, "gnu.out", "counter"), symbol(dir, "gnu.out", "buffer")),
            "GNU ld 2.44 keeps .data and .bss where they were"
        );
    }
    assert_eq!(hooks, 0x41_0000, "the label keeps the removed section's aligned address");
    assert!(
        counter < 0x40_3000 && buffer < 0x40_3000,
        ".data/.bss must not move to the removed section's ALIGN: counter {counter:#x}, buffer {buffer:#x}"
    );
}

/// Severity: wrong-output. Input: compiler-generated (a writable C table
/// whose start marker is a zero-length array in its own section, placed by
/// an `INSERT AFTER .text` / `INSERT AFTER .rodata` script).
/// Rule: GNU ld 2.44 removes an `INSERT`ed output section that ends up
/// empty, so its flags take no part in the segment map: with
/// `SECTIONS { .hooks : { *(.hooks) } } INSERT AFTER .text;` and an empty
/// writable `.hooks` (`int hooks_start[0]`), the code `PT_LOAD` stays `R E`,
/// and with `INSERT AFTER .rodata` the `.rodata` `PT_LOAD` stays `R`
/// (`-static`, `-no-pie` and `-pie` alike). With a non-empty `.hooks` both
/// linkers make the code segment RWX, and with the same layout written as a
/// full `-T` script bald drops the empty section as GNU ld does. Under
/// `INSERT` bald still groups the empty section into the segment of its
/// insertion point and ORs its `PF_W` into it (the GNU-insert grouping in
/// `crates/bald-layout-segments/src/lib.rs` keeps empty script sections):
/// the code segment becomes `RWE` (bald itself warns "LOAD segment at
/// 0x401000 has RWX permissions"), and after `.rodata` the read-only data
/// and `.eh_frame` land in an RW `PT_LOAD`. Distinct from the open
/// audit38_script::gnu_insert_after_bss_of_an_empty_marker_section_keeps_the_marker_at_the_end_of_bss
/// (an extra empty LOAD past `.bss`; dropping empty LOADs does not fix the
/// permissions merged into a non-empty one).
/// Consequence: writable, executable code pages (W^X violated; SELinux
/// `execmod` denials, hardening checkers fail) and writable constants.
#[test]
fn gnu_insert_of_an_empty_writable_section_does_not_make_code_writable() {
    for tool in ["gcc", "nm", "readelf"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    compile(
        dir,
        "__attribute__((section(\".hooks\"), used)) int hooks_start[0];\n\
         const char msg[] = \"hi\";\nint counter = 1;\nchar buffer[64];\n\
         void _start(void) { for (;;) buffer[counter] += msg[1]; }\n",
    );
    let mut failures = Vec::new();
    for (anchor, symbol_name) in [(".text", "_start"), (".rodata", "msg")] {
        let script = format!("h{}.ld", anchor.trim_start_matches('.'));
        std::fs::write(dir.join(&script), format!("SECTIONS {{ .hooks : {{ *(.hooks) }} }} INSERT AFTER {anchor};\n"))
            .unwrap();
        let mut outputs = vec![("bald", format!("bald{anchor}"))];
        if Path::new(GNU_LD).exists() {
            outputs.push(("GNU ld 2.44", format!("gnu{anchor}")));
        }
        for (linker, image) in outputs {
            let program = if linker == "bald" { dir.join("ld") } else { Path::new(GNU_LD).to_path_buf() };
            run(Command::new(program).current_dir(dir).args(["-static", "-T", &script, "f.o", "-o", &image]), linker);
            let address = symbol(dir, &image, symbol_name);
            let load = loads(dir, &image)
                .into_iter()
                .find(|&(vaddr, memsz, _, _)| (vaddr..vaddr + memsz).contains(&address))
                .unwrap_or_else(|| panic!("{image}: no PT_LOAD holds {symbol_name}"));
            if load.2 {
                failures.push(format!(
                    "{linker}, INSERT AFTER {anchor}: the PT_LOAD holding {symbol_name} at {:#x} is writable \
                     (executable: {})",
                    load.0, load.3
                ));
            }
        }
    }
    assert!(failures.is_empty(), "an empty, removed INSERT section must not add PF_W: {failures:#?}");
}
