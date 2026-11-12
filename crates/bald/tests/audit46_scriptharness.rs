#![cfg(target_os = "linux")]
//! Round-46 audit: linker-script layout, found by the persistent script-layout
//! harness (INSERT fragments, full default-script copies, attributes, output
//! kinds, orphans and bare-metal MEMORY scripts, each compared against a
//! no-content control link per linker). GNU personality against GNU ld 2.44,
//! ld.lld personality against LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Target {
    cc: &'static str,
    gnu_ld: &'static str,
    runner: &'static [&'static str],
}

const X86_64: Target = Target { cc: "gcc", gnu_ld: "/opt/bald-test/binutils-2.44/bin/ld", runner: &[] };
const TARGETS: [Target; 3] = [
    X86_64,
    Target {
        cc: "aarch64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
        runner: &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
    },
    Target {
        cc: "riscv64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
        runner: &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
    },
];

#[derive(Clone, Copy, PartialEq)]
enum Personality {
    Gnu,
    Lld,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn available(target: &Target) -> bool {
    have(target.cc) && target.runner.first().is_none_or(|runner| have(runner))
}

/// A directory holding an `ld` (GNU) or `ld.lld` symlink, for `cc -B<dir>/`.
fn linker_dir(root: &Path, name: &str, personality: Personality, program: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let link = if personality == Personality::Gnu { "ld" } else { "ld.lld" };
    std::os::unix::fs::symlink(program, dir.join(link)).unwrap();
    dir
}

/// Links with `cc -B<ld_dir>/`; `Err` holds the link error.
fn link(
    dir: &Path,
    target: &Target,
    personality: Personality,
    ld_dir: &Path,
    args: &[&str],
    image: &str,
) -> Result<PathBuf, String> {
    let mut command = Command::new(target.cc);
    command.current_dir(dir).arg(format!("-B{}/", ld_dir.display()));
    if personality == Personality::Lld {
        command.arg("-fuse-ld=lld");
    }
    let output = command.args(args).args(["-o", image]).env("BALD_CACHE", "0").output().expect("spawn compiler driver");
    if output.status.success() {
        Ok(dir.join(image))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

fn run(target: &Target, image: &Path) -> String {
    let mut command = match target.runner.split_first() {
        Some((program, rest)) => {
            let mut command = Command::new(program);
            command.args(rest).arg(image);
            command
        }
        None => Command::new(image),
    };
    let run = command.output().expect("run program");
    format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout).trim())
}

/// Links with the reference (when installed) and bald for `targets`, runs each
/// image and hands (cc, reference, bald) results to `check`.
fn each_target(
    targets: &[Target],
    personality: Personality,
    files: &[(&str, &str)],
    args: &[&str],
    mut check: impl FnMut(&Target, Option<Result<PathBuf, String>>, Result<PathBuf, String>),
) {
    let mut ran = false;
    for target in targets {
        if !available(target) {
            eprintln!("skipping {}: toolchain or qemu missing", target.cc);
            continue;
        }
        ran = true;
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let reference = match personality {
            Personality::Gnu => Path::new(target.gnu_ld).exists().then(|| PathBuf::from(target.gnu_ld)),
            Personality::Lld => Some(bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld)),
        };
        let reference = reference.map(|program| {
            let ld_dir = linker_dir(dir, "reference", personality, &program);
            link(dir, target, personality, &ld_dir, args, "reference.out")
        });
        let bald = linker_dir(dir, "bald", personality, &bald_executable());
        check(target, reference, link(dir, target, personality, &bald, args, "bald.out"));
    }
    if !ran {
        eprintln!("skipping: no toolchain");
    }
}

/// `readelf -lW`: the flags of the PT_LOAD holding `section`, and whether a
/// PT_GNU_RELRO segment exists.
fn load_flags_of(image: &Path, section: &str) -> (String, bool) {
    let output = Command::new("readelf").arg("-lW").arg(image).output().expect("run readelf");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let headers: Vec<String> = text
        .lines()
        .filter(|line| {
            let mut words = line.split_whitespace();
            words.next().is_some_and(|kind| kind.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                && words.next().is_some_and(|offset| offset.starts_with("0x"))
        })
        .map(|line| line.trim().to_owned())
        .collect();
    let relro = headers.iter().any(|line| line.starts_with("GNU_RELRO"));
    let mapping = text.split("Section to Segment mapping:").nth(1).unwrap_or("");
    for (index, row) in mapping.lines().skip(2).enumerate() {
        if row.split_whitespace().skip(1).any(|name| name == section) {
            if let Some(header) = headers.get(index).filter(|header| header.starts_with("LOAD")) {
                let flags = header.split_whitespace().collect::<Vec<_>>();
                // LOAD off vaddr paddr filesz memsz FLAGS... align
                return (flags[6..flags.len() - 1].concat(), relro);
            }
        }
    }
    (String::new(), relro)
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER
/// .rodata` fragment for an optional, cache-line aligned table) with
/// compiler-generated C; found by the round-46 script-layout harness (space
/// I.gnu, 4 configs: `AFTER .rodata` and `BEFORE .eh_frame`, leading or
/// trailing `ALIGN`).
/// Rule: GNU ld 2.44 removes
/// `.tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; }`
/// when nothing feeds it: in a `-static` x86-64 program `.rodata`,
/// `.eh_frame` and the other read-only sections stay in a read-only PT_LOAD
/// and `.data.rel.ro`/`.got` keep their PT_GNU_RELRO. bald keeps the empty
/// description as a writable NOBITS section between `.rodata` and
/// `.eh_frame`, merges every read-only section from `.rodata` on into the
/// one `RW` PT_LOAD with `.data` and `.bss`, and drops PT_GNU_RELRO. With
/// `-pie`/`-no-pie`, with one table entry, and on AArch64/RISC-V bald
/// matches. Distinct from the fixed
/// audit40_arch::gnu_insert_of_an_empty_writable_section_does_not_make_code_writable
/// (dynamic links, code segment) - this is the `-static` read-only data form.
/// Consequence: constant data and unwind tables become writable and RELRO
/// protection is lost for every static program whose table is empty.
/// Likely crate: empty INSERT description kept for its `ALIGN` in static
/// layouts (`crates/bald-layout-segments/src/lib.rs` `drop_empty_sections`).
#[test]
fn gnu_static_empty_aligned_insert_after_rodata_keeps_rodata_read_only() {
    let main = "#include <stdio.h>\nextern const char __tbl_start[], __tbl_end[];\nconst char msg[] = \"ro\";\n\
        int main(void) { printf(\"%s %d\\n\", msg, (int)(__tbl_end - __tbl_start)); return 0; }\n";
    let script =
        "SECTIONS { .tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; } } INSERT AFTER .rodata;\n";
    let mut failures = Vec::new();
    each_target(
        &[X86_64],
        Personality::Gnu,
        &[("m.c", main), ("tbl.ld", script)],
        &["-static", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert_eq!(load_flags_of(&reference, ".rodata"), ("R".to_owned(), true), "GNU ld 2.44");
                assert_eq!(run(target, &reference), "rc=Some(0) ro 0");
            }
            match bald {
                Ok(image) => {
                    let flags = load_flags_of(&image, ".rodata");
                    if flags != ("R".to_owned(), true) {
                        failures.push(format!(
                            "{}: .rodata PT_LOAD flags / GNU_RELRO present: {flags:?}, GNU ld: (\"R\", true)",
                            target.cc
                        ));
                    }
                }
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER
/// .data.rel.ro` fragment collecting a const pointer table) with
/// compiler-generated C; found by the round-46 script-layout harness (space
/// I.gnu, 12 configs: labels or PROVIDE, `-pie`/`-no-pie`, and
/// `INSERT AFTER .dynamic` in `-static`).
/// Rule: when the program has no `.data.rel.ro` input at all (most small C
/// programs) and no object feeds the table, GNU ld 2.44 removes the empty
/// `.tbl` description but keeps its symbol assignments at the location
/// counter of the anchor statement: `__tbl_start`/`__tbl_end` sit between
/// `.fini_array` and `.dynamic`, below `.data`, so the program prints
/// `below_data=1 empty=1` (x86-64, AArch64, RISC-V 64). bald moves both
/// labels to the end of the image (`_end`, after `.bss`): `below_data=0`.
/// With a table entry, with `INSERT BEFORE`, and with an anchor that has
/// output, bald matches.
/// Consequence: start/end symbols of an empty table point past the image,
/// past every object of the program (address comparisons, `_end`-relative
/// heap or bounds checks on the table see a bogus range).
/// Likely crate: INSERT position of an anchor without output
/// (`crates/bald-layout-assign-addresses/src/insert.rs`).
#[test]
fn gnu_labels_of_an_empty_insert_after_an_absent_anchor_stay_at_the_anchor() {
    let main = "#include <stdio.h>\n#include <stdint.h>\nextern char __tbl_start[], __tbl_end[];\nint counter = 1;\n\
        int main(void) {\n  printf(\"below_data=%d empty=%d\\n\", (uintptr_t)__tbl_start < (uintptr_t)&counter, \
        __tbl_start == __tbl_end);\n  return 0;\n}\n";
    let script = "SECTIONS { .tbl : { __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; } } INSERT AFTER .data.rel.ro;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Gnu,
        &[("m.c", main), ("tbl.ld", script)],
        &["-pie", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(
                    run(target, &reference.expect("GNU ld 2.44 links")),
                    "rc=Some(0) below_data=1 empty=1",
                    "{}: GNU ld 2.44",
                    target.cc
                );
            }
            let bald = bald.map(|image| run(target, &image));
            if bald.as_deref() != Ok("rc=Some(0) below_data=1 empty=1") {
                failures.push(format!("{}: GNU ld 2.44 prints below_data=1 empty=1; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER .bss`
/// fragment defining an end-of-image marker by assignment only) with
/// compiler-generated C, linked by gcc `-fuse-ld=lld`; found by the round-46
/// script-layout harness (space I.lld, 6 configs: label or PROVIDE, `-pie`,
/// `-no-pie`, `-static`).
/// Rule: LLD 23 keeps an output section that holds only symbol assignments
/// (`.image_end : { image_end = .; }`) as an empty PROGBITS section after
/// `.bss`, so `_end` and `_edata` are the marker: the program prints
/// `end_minus_marker=0` (x86-64, AArch64, RISC-V 64). bald's ld.lld
/// personality places `image_end` a page on but leaves `_end` at the end of
/// `.bss`: `end_minus_marker` is negative. The input-section form of this
/// case (`char image_end[0]` in its own section) was repaired for
/// audit42_script::lld_insert_after_bss_of_an_empty_marker_section_ends_the_image_at_the_marker;
/// the assignment-only form was not.
/// Consequence: code that uses the marker or `_end` as the end of the loaded
/// image (heap start, image size) disagrees by up to a page.
/// Likely crate: ld.lld `_end`/`_edata` over trailing symbol-only sections
/// (`crates/bald-layout-assign-values`, linker-made image bounds).
#[test]
fn lld_insert_after_bss_of_an_assignment_only_section_ends_the_image_at_the_marker() {
    let main = "#include <stdio.h>\nextern char image_end[], _end[];\nchar buffer[300];\n\
        int main(void) { buffer[1] = 1; printf(\"end_minus_marker=%ld\\n\", (long)(_end - image_end)); return 0; }\n";
    let script = "SECTIONS { .image_end : { image_end = .; } } INSERT AFTER .bss;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Lld,
        &[("m.c", main), ("end.ld", script)],
        &["-pie", "m.c", "-Wl,-T,end.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(
                    run(target, &reference.expect("LLD 23 links")),
                    "rc=Some(0) end_minus_marker=0",
                    "{}: LLD 23",
                    target.cc
                );
            }
            let bald = bald.map(|image| run(target, &image));
            if bald.as_deref() != Ok("rc=Some(0) end_minus_marker=0") {
                failures.push(format!("{}: LLD 23 prints end_minus_marker=0; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER .bss`
/// fragment for a page-aligned end-of-image marker) with compiler-generated
/// C; found by the round-46 script-layout harness (spaces A.gnu and B.gnu,
/// 12 configs: `ALIGN(4096)` before or after the colon, `AFTER .bss` and
/// `AFTER .data`, `-pie`/`-no-pie`/`-static`).
/// Rule: GNU ld 2.44 evaluates the address expression of an output section
/// it then removes as empty, so
/// `.image_end ALIGN(0x1000) : { image_end = .; }` after `.bss` advances
/// the location counter to the next page and `_end` (assigned after it in
/// the default script) equals `image_end`: the program prints
/// `end_minus_marker=0` (x86-64, AArch64, RISC-V 64). bald gives
/// `image_end` the page-aligned address but leaves `_end` at the end of
/// `.bss` (`end_minus_marker` negative); `INSERT AFTER .data` likewise
/// leaves `.bss` on the old page while the labels move past `_end`. Without
/// the `ALIGN` the marker case was repaired in 9f7ca78de
/// (audit38_script::gnu_insert_after_bss_of_an_empty_marker_section_keeps_the_marker_at_the_end_of_bss).
/// Consequence: `_end`-based heap/image-size code and the marker disagree by
/// up to a page.
/// Likely crate: location counter after a removed empty output section with
/// an address expression (`crates/bald-layout-assign-addresses`).
#[test]
fn gnu_removed_empty_section_with_an_aligned_address_still_advances_the_location_counter() {
    let main = "#include <stdio.h>\nextern char image_end[], _end[];\nchar buffer[300];\n\
        int main(void) { buffer[1] = 1; printf(\"end_minus_marker=%ld\\n\", (long)(_end - image_end)); return 0; }\n";
    let script = "SECTIONS { .image_end ALIGN(0x1000) : { image_end = .; } } INSERT AFTER .bss;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Gnu,
        &[("m.c", main), ("end.ld", script)],
        &["-pie", "m.c", "-Wl,-T,end.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(
                    run(target, &reference.expect("GNU ld 2.44 links")),
                    "rc=Some(0) end_minus_marker=0",
                    "{}: GNU ld 2.44",
                    target.cc
                );
            }
            let bald = bald.map(|image| run(target, &image));
            if bald.as_deref() != Ok("rc=Some(0) end_minus_marker=0") {
                failures.push(format!("{}: GNU ld 2.44 prints end_minus_marker=0; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER
/// .init_array` fragment placing a page-aligned constant table in the RELRO
/// region) with compiler-generated C; found by the round-46 script-layout
/// harness (spaces A.gnu and B.gnu, 8 configs: `AFTER .init_array` and
/// `AFTER .data.rel.ro`, `-pie`/`-no-pie`, x86-64 and AArch64).
/// Rule: GNU ld 2.44 keeps
/// `.tbl ALIGN(0x1000) : { KEEP(*(.tbl)) }` (one `const` entry) inside
/// PT_GNU_RELRO together with `.fini_array`, `.dynamic` and `.got`, which
/// follow it. bald ends PT_GNU_RELRO at `.init_array`, before the table:
/// the table, `.dynamic` and `.got` stay writable after relocation. With
/// `ALIGN(16)` bald matches.
/// Consequence: RELRO no longer protects the GOT or the dynamic section of
/// the program (and the table meant to be read-only after start-up).
/// Likely crate: RELRO range over a page-aligned output section inside it
/// (`crates/bald-layout-segments`, RELRO end computation).
#[test]
fn gnu_page_aligned_insert_inside_relro_keeps_the_got_in_relro() {
    let main = "#include <stdio.h>\nextern const int __tbl_start[] __attribute__((weak));\n\
        __attribute__((section(\".tbl\"), used)) static const int entry = 7;\n\
        int main(void) { printf(\"%d\\n\", entry); return 0; }\n";
    let script = "SECTIONS { .tbl ALIGN(0x1000) : { KEEP(*(.tbl)) } } INSERT AFTER .init_array;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS[..2],
        Personality::Gnu,
        &[("m.c", main), ("tbl.ld", script)],
        &["-pie", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert!(relro_holds(&reference, ".got"), "{}: GNU ld 2.44 keeps .got in GNU_RELRO", target.cc);
                assert_eq!(run(target, &reference), "rc=Some(0) 7");
            }
            match bald {
                Ok(image) if relro_holds(&image, ".got") && relro_holds(&image, ".tbl") => {}
                Ok(_) => failures.push(format!(
                    "{}: GNU ld 2.44 keeps .tbl and .got in GNU_RELRO; bald's GNU_RELRO does not",
                    target.cc
                )),
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Whether `readelf -lW` maps `section` into the PT_GNU_RELRO segment.
fn relro_holds(image: &Path, section: &str) -> bool {
    let output = Command::new("readelf").arg("-lW").arg(image).output().expect("run readelf");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let kinds: Vec<&str> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let kind = words.next()?;
            (kind.chars().all(|c| c.is_ascii_uppercase() || c == '_') && words.next()?.starts_with("0x"))
                .then_some(kind)
        })
        .collect();
    let mapping = text.split("Section to Segment mapping:").nth(1).unwrap_or("");
    mapping.lines().skip(2).enumerate().any(|(index, row)| {
        kinds.get(index) == Some(&"GNU_RELRO") && row.split_whitespace().skip(1).any(|name| name == section)
    })
}

/// Severity: wrong-output. Input: real-script (a project `INSERT AFTER
/// .data` fragment reserving a heap area by `. +=`) with compiler-generated
/// C, linked by gcc `-fuse-ld=lld`; found by the round-46 script-layout
/// harness (space B.lld, 4 configs: `AFTER`/`BEFORE .rodata`, `.data`,
/// `-pie`/`-no-pie`; also `BEFORE .bss`).
/// Rule: LLD 23 writes `.heap : { heap_start = .; . += 0x3000; heap_end = .; }`
/// as a PROGBITS section whose zero bytes are in the file, inside the RW
/// PT_LOAD; `strip` and `objcopy` accept the output. bald's ld.lld
/// personality gives `.heap` PROGBITS type and a 0x3000-byte file range but
/// ends the file image before it (the PT_LOAD covers it only as memsz), so
/// the section extends past the end of the file: GNU strip reports "has a
/// section extending past end of file" / "allocated section `.heap' not in
/// segment" and refuses to write the output. The GNU personality matches GNU
/// ld.
/// Consequence: packaging steps (strip, objcopy --only-keep-debug) fail on
/// every such program.
/// Likely crate: ld.lld section type/file placement of a gap-only output
/// section (`crates/bald-layout-segments`, file offsets of trailing
/// zero-fill sections).
#[test]
fn lld_reservation_only_insert_section_lies_inside_the_file_image() {
    if !have("strip") {
        eprintln!("skipping: strip missing");
        return;
    }
    let main = "#include <stdio.h>\n#include <string.h>\nextern char heap_start[], heap_end[];\nint counter = 1;\n\
        int main(void) { memset(heap_start, 7, heap_end - heap_start); printf(\"heap=%ld\\n\", (long)(heap_end - heap_start)); return 0; }\n";
    let script = "SECTIONS { .heap : { heap_start = .; . += 0x3000; heap_end = .; } } INSERT AFTER .data;\n";
    let mut failures = Vec::new();
    each_target(
        &[X86_64],
        Personality::Lld,
        &[("m.c", main), ("heap.ld", script)],
        &["-pie", "m.c", "-Wl,-T,heap.ld"],
        |target, reference, bald| {
            let strip = |image: &Path| {
                let stripped = image.with_extension("stripped");
                let output = Command::new("strip").arg("-o").arg(&stripped).arg(image).output().expect("run strip");
                if output.status.success() {
                    Ok(run(target, &stripped))
                } else {
                    Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
                }
            };
            if let Some(reference) = reference {
                assert_eq!(strip(&reference.expect("LLD 23 links")), Ok("rc=Some(0) heap=12288".to_owned()), "LLD 23");
            }
            let bald = bald.map_err(|error| format!("link: {error}")).and_then(|image| strip(&image));
            if bald.as_deref() != Ok("rc=Some(0) heap=12288") {
                failures.push(format!("{}: LLD 23 output strips and runs; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (a C-preprocessed `INSERT
/// AFTER .text` fragment reserving `CONFIG_RESERVE_SIZE` bytes, configured
/// to 0, so the script reads `. += 0;`) with compiler-generated C; found by
/// the round-46 script-layout harness (space B.gnu: `BEFORE .rodata`,
/// `-pie`/`-no-pie`; also `AFTER .text`, `-static`, AArch64, RISC-V 64).
/// Rule: GNU ld 2.44 removes
/// `.reserve : { __reserve_start = .; . += 0; __reserve_end = .; }` as
/// empty and keeps the code PT_LOAD `R E` (x86-64, AArch64, RISC-V 64).
/// bald keeps it as a writable section inside the code segment and makes
/// that PT_LOAD `RWE` (it warns "LOAD segment ... has RWX permissions").
/// `. = . + 0;` does the same; `. = .;`, a size from a symbol and an omitted
/// statement match GNU ld. The repaired
/// audit40_arch::gnu_insert_of_an_empty_writable_section_does_not_make_code_writable
/// covers the label-only body; the zero-size `. +=` form still widens the
/// segment.
/// Consequence: the program's code is writable (and executable data
/// mappings appear) for every build whose reservation is configured to 0.
/// Likely crate: empty-section removal treating a zero `. +=` as content
/// (`crates/bald-layout-segments/src/lib.rs` `drop_empty_sections`).
#[test]
fn gnu_zero_size_dot_advance_in_an_insert_section_does_not_make_code_writable() {
    let main = "#include <stdio.h>\nint main(void) { puts(\"ok\"); return 0; }\n";
    let script = "SECTIONS { .reserve : { __reserve_start = .; . += 0; __reserve_end = .; } } INSERT AFTER .text;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Gnu,
        &[("m.c", main), ("reserve.ld", script)],
        &["-pie", "m.c", "-Wl,-T,reserve.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert_eq!(load_flags_of(&reference, ".text").0, "RE", "{}: GNU ld 2.44", target.cc);
                assert_eq!(run(target, &reference), "rc=Some(0) ok");
            }
            match bald {
                Ok(image) => {
                    let flags = load_flags_of(&image, ".text").0;
                    if flags != "RE" {
                        failures.push(format!("{}: GNU ld 2.44 maps .text R E; bald: {flags}", target.cc));
                    }
                }
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: runtime. Input: real-script (a project `INSERT AFTER .tdata`
/// fragment for an aligned table, linked with LLD - GNU ld rejects the TLS
/// gap) with compiler-generated C, linked by `aarch64-linux-gnu-gcc
/// -fuse-ld=lld`; found by the round-46 script-layout harness (space
/// I.lld on AArch64, 36 configs: `AFTER .tdata` / `BEFORE .tbss`, leading or
/// trailing `ALIGN`, empty or with a const or code entry, `-pie`,
/// `-no-pie`, `-static`).
/// Rule: LLD 23 links
/// `.tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; }`
/// between `.tdata` and `.tbss` and the program reads and writes its TLS
/// variables normally (`3 4`). bald's ld.lld personality links it too, but
/// its AArch64 program dies with SIGSEGV before printing (its PT_TLS grows
/// to a 64 KiB file image spanning the table; x86-64 and RISC-V 64 run).
/// Consequence: the program crashes at start-up.
/// Likely crate: ld.lld TLS segment / TP offsets with a non-TLS section
/// between `.tdata` and `.tbss` on AArch64 (`crates/bald-layout-segments`,
/// TLS template bounds).
#[test]
fn lld_aarch64_aligned_insert_between_tdata_and_tbss_keeps_tls_working() {
    let main = "#include <stdio.h>\n__thread int tv = 3;\n__thread int tb;\n\
        int main(void) { tb = 4; printf(\"%d %d\\n\", tv, tb); return 0; }\n";
    let script =
        "SECTIONS { .tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .; } } INSERT AFTER .tdata;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS[1..2],
        Personality::Lld,
        &[("m.c", main), ("tbl.ld", script)],
        &["-pie", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(run(target, &reference.expect("LLD 23 links")), "rc=Some(0) 3 4", "{}: LLD 23", target.cc);
            }
            let bald = bald.map(|image| run(target, &image));
            if bald.as_deref() != Ok("rc=Some(0) 3 4") {
                failures.push(format!("{}: LLD 23 prints 3 4; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}
