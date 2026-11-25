#![cfg(target_os = "linux")]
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
        if row.split_whitespace().skip(1).any(|name| name == section)
            && let Some(header) = headers.get(index).filter(|header| header.starts_with("LOAD"))
        {
            let flags = header.split_whitespace().collect::<Vec<_>>();
            // LOAD off vaddr paddr filesz memsz FLAGS... align
            return (flags[6..flags.len() - 1].concat(), relro);
        }
    }
    (String::new(), relro)
}

/// Output alignment makes the body's leading ALIGN a no-op regardless of
/// differences in libc input sizes and default linker section ordering. An
/// unfed body must then leave read-only data and RELRO permissions intact.
/// Without output alignment, ALIGN may allocate real writable padding even
/// when the table's two labels have the same value.
#[test]
fn gnu_static_empty_aligned_insert_after_rodata_keeps_rodata_read_only() {
    check_static_aligned_insert_after_rodata(
        ". = ALIGN(64); __tbl_start = .; KEEP(*(.tbl)) __tbl_end = .;",
        ("R".to_owned(), true),
        "rc=Some(0) ro 0",
    );
}

#[test]
fn gnu_static_nonempty_alignment_padding_after_rodata_remains_writable() {
    check_static_aligned_insert_after_rodata(
        "__tbl_start = .; . += 1; . = ALIGN(64); __tbl_end = .;",
        ("RW".to_owned(), false),
        "rc=Some(0) ro 64",
    );
}

fn check_static_aligned_insert_after_rodata(body: &str, expected_flags: (String, bool), expected_run: &str) {
    let main = "#include <stdio.h>\nextern const char __tbl_start[], __tbl_end[];\nconst char msg[] = \"ro\";\n\
        int main(void) { printf(\"%s %d\\n\", msg, (int)(__tbl_end - __tbl_start)); return 0; }\n";
    let script = format!("SECTIONS {{ .tbl : ALIGN(64) {{ {body} }} }} INSERT AFTER .rodata;\n");
    let mut failures = Vec::new();
    each_target(
        &[X86_64],
        Personality::Gnu,
        &[("m.c", main), ("tbl.ld", &script)],
        &["-static", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert_eq!(load_flags_of(&reference, ".rodata"), expected_flags, "GNU ld 2.44");
                assert_eq!(run(target, &reference), expected_run);
            }
            match bald {
                Ok(image) => {
                    let flags = load_flags_of(&image, ".rodata");
                    if flags != expected_flags {
                        failures.push(format!(
                            "{}: .rodata PT_LOAD flags / GNU_RELRO present: {flags:?}, GNU ld: {expected_flags:?}",
                            target.cc
                        ));
                    }
                    assert_eq!(run(target, &image), expected_run);
                }
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// When the program has no `.data.rel.ro` input at all (most small C programs)
/// and no object feeds the table, GNU ld 2.44 removes the empty `.tbl`
/// description but keeps its symbol assignments at the location counter of the
/// anchor statement: `__tbl_start`/`__tbl_end` sit between `.fini_array` and
/// `.dynamic`, below `.data`, so the program prints `below_data=1 empty=1`
/// (x86-64, AArch64, RISC-V 64).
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

/// LLD 23 keeps an output section that holds only symbol assignments
/// (`.image_end : { image_end = .; }`) as an empty PROGBITS section after
/// `.bss`, so `_end` and `_edata` are the marker: the program prints
/// `end_minus_marker=0` (x86-64, AArch64, RISC-V 64).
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

/// GNU ld 2.44 evaluates the address expression of an output section it then
/// removes as empty, so `.image_end ALIGN(0x1000) : { image_end = .; }` after
/// `.bss` advances the location counter to the next page and `_end` (assigned
/// after it in the default script) equals `image_end`: the program prints
/// `end_minus_marker=0` (x86-64, AArch64, RISC-V 64).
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

/// GNU ld 2.44 keeps `.tbl ALIGN(0x1000) : { KEEP(*(.tbl)) }` (one `const`
/// entry) inside PT_GNU_RELRO together with `.fini_array`, `.dynamic` and
/// `.got`, which follow it.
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

/// LLD 23 writes `.heap : { heap_start = .; . += 0x3000; heap_end = .; }` as a
/// PROGBITS section whose zero bytes are in the file, inside the RW PT_LOAD;
/// `strip` and `objcopy` accept the output.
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

/// GNU ld 2.44 removes `.reserve : { __reserve_start = .; . += 0; __reserve_end
/// = .; }` as empty and keeps the code PT_LOAD `R E` (x86-64, AArch64, RISC-V
/// 64). `. = . + 0;` does the same; `. = .;`, a size from a symbol and an
/// omitted statement match GNU ld.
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

/// LLD 23 links `.tbl : { . = ALIGN(64); __tbl_start = .; KEEP(*(.tbl))
/// __tbl_end = .; }` between `.tdata` and `.tbss` and the program reads and
/// writes its TLS variables normally (`3 4`).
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
