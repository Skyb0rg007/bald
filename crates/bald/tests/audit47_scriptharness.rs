#![cfg(target_os = "linux")]
//! Round-47 audit: linker-script contents, relocations and RELRO, found by
//! the persistent script-layout harness extended with section-contents,
//! dynamic-relocation, DT_* and RELRO-coverage facts, LLD-compatible full
//! scripts (LLD's own section order, GNU's default script, firmware MEMORY /
//! PHDRS and vmlinux.lds shapes) and LTO table inputs. GNU personality
//! against GNU ld 2.44, ld.lld personality against LLD 23.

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

/// Links with the reference (when installed) and bald for `targets` and hands
/// (target, reference, bald) results to `check`.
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

fn readelf(image: &Path, flag: &str) -> String {
    let output = Command::new("readelf").arg(flag).arg(image).output().expect("run readelf");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn hex(word: &str) -> u64 {
    u64::from_str_radix(word.trim_start_matches("0x"), 16).unwrap_or(0)
}

/// Whether some PT_GNU_RELRO segment covers the whole of `section`.
fn relro_covers(image: &Path, section: &str) -> bool {
    let sections = readelf(image, "-SW");
    let Some((start, size)) = sections.lines().find_map(|line| {
        let line = line.split_once(']').map_or(line, |(_, rest)| rest);
        let words: Vec<&str> = line.split_whitespace().collect();
        (words.first() == Some(&section)).then(|| (hex(words[2]), hex(words[4])))
    }) else {
        return false;
    };
    readelf(image, "-lW").lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words.first() == Some(&"GNU_RELRO") && {
            let (vaddr, memsz) = (hex(words[2]), hex(words[5]));
            vaddr <= start && start + size <= vaddr + memsz
        }
    })
}

/// Severity: wrong-output. Input: real-script (an `INSERT BEFORE .dynamic`
/// fragment for a constant table, and the same table in an LLD-style full
/// `-T` script that lists `.data.rel.ro`, the table, `.dynamic` and `.got`)
/// with compiler-generated C; found by the round-47 harness (spaces L.lld,
/// R.lld: ~1100 configs - a read-only or non-RELRO writable section placed
/// after `.tbss`, `.init_array` or `.data.rel.ro`, or before/after `.got`,
/// with INSERT, LLD's own order, or GNU's default script; -pie, -no-pie,
/// -shared, -static-pie).
/// Rule: when a section that is not RELRO lies between RELRO sections, LLD 23
/// still protects the RELRO sections on both sides: it emits one
/// PT_GNU_RELRO per run (or, with GNU's `DATA_SEGMENT_RELRO_END` script, one
/// segment spanning the read-only section), so `.dynamic` and `.got` stay
/// covered. bald ends PT_GNU_RELRO at the first non-RELRO section: every
/// RELRO section after it - `.dynamic`, `.got`, `.got.plt` under `-z now` -
/// is left writable.
/// Consequence: the GOT (and with `-z now` the PLT slots) remain writable
/// after relocation - the hardening RELRO exists for is lost.
/// Likely crate: RELRO segment construction (`crates/bald-layout-segments`).
#[test]
fn lld_relro_split_by_a_read_only_script_section_protects_the_got() {
    let main = "#include <stdio.h>\nint counter = 5;\nint *const pc = &counter;\n\
        __attribute__((section(\".rotable\"), used)) const char table[4] = {7, 1, 2, 3};\n\
        int main(void) { printf(\"%d %d\\n\", *pc, table[0]); return 0; }\n";
    let insert = "SECTIONS { .rotable : { KEEP(*(.rotable)) } } INSERT BEFORE .dynamic;\n";
    let full = "SECTIONS\n{\n  . = SEGMENT_START(\"text-segment\", 0x400000) + SIZEOF_HEADERS;\n\
        .rodata : { *(.rodata .rodata.*) }\n  .eh_frame : { KEEP(*(.eh_frame)) }\n\
        . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n  .text : { *(.text .text.*) }\n\
        . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
        .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array)) }\n\
        .fini_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP(*(.fini_array)) }\n\
        .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }\n  .rotable : { KEEP(*(.rotable)) }\n\
        .dynamic : { *(.dynamic) }\n  .got : { *(.got) }\n  .got.plt : { *(.got.plt) }\n\
        . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
        .data : { *(.data .data.*) }\n  .bss : { *(.bss .bss.*) *(COMMON) }\n}\n";
    let mut failures = Vec::new();
    for (name, script) in [("insert", insert), ("full", full)] {
        let script_arg = format!("-Wl,-T,{name}.ld");
        let file = format!("{name}.ld");
        each_target(
            &[X86_64],
            Personality::Lld,
            &[("m.c", main), (&file, script)],
            &["-O1", "-pie", "m.c", &script_arg],
            |target, reference, bald| {
                if let Some(reference) = reference {
                    let reference = reference.expect("LLD 23 links");
                    assert_eq!(run(target, &reference), "rc=Some(0) 5 7", "LLD 23 ({name})");
                    assert!(relro_covers(&reference, ".got"), "LLD 23 ({name}): a PT_GNU_RELRO covers .got");
                }
                match bald {
                    Ok(image) => {
                        if !relro_covers(&image, ".got") || !relro_covers(&image, ".dynamic") {
                            failures.push(format!("{name}: no PT_GNU_RELRO covers .got/.dynamic in bald's output"));
                        }
                    }
                    Err(error) => failures.push(format!("{name}: bald rejects: {error}")),
                }
            },
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: runtime. Input: real-script (an `INSERT AFTER .data` fragment
/// for a cache-line aligned table: `.tbl : { . = ALIGN(64); KEEP(*(.tbl)) }`)
/// with compiler-generated C; found by the round-47 harness (space R.lld,
/// ~100 configs: any INSERT section with an `ALIGN` - leading `. = ALIGN()`
/// or an `ALIGN(64)` address - anywhere in the image, -pie/-shared, x86-64,
/// AArch64 and RISC-V 64).
/// Rule: LLD 23 pads the end of PT_GNU_RELRO to a page boundary
/// (`.relro_padding`), because the loader rounds the end of the RELRO range
/// DOWN to a page before `mprotect`: the program's `.data.rel.ro` becomes
/// read-only and writing it faults (`relro=protected`). With such an INSERT
/// section bald stops padding: PT_GNU_RELRO starts on a page and ends inside
/// it, so the loader protects nothing and the write succeeds
/// (`relro=writable`). Without the `ALIGN` bald pads like LLD.
/// Consequence: RELRO is silently void - `.data.rel.ro`, `.dynamic` and the
/// GOT stay writable at run time.
/// Likely crate: RELRO end padding once a script section changes alignment
/// (`crates/bald-layout-segments` / `crates/bald-layout-assign-addresses`).
#[test]
fn lld_insert_section_with_an_align_keeps_relro_page_padded() {
    let main = "#include <stdio.h>\n#include <signal.h>\n#include <setjmp.h>\nstatic sigjmp_buf jb;\n\
        static void h(int s) { (void)s; siglongjmp(jb, 1); }\nint counter = 5;\nint *const pc = &counter;\n\
        const char tbl[4] __attribute__((section(\".tbl\"), used)) = {1};\nint main(void) {\n  signal(SIGSEGV, h);\n\
        if (sigsetjmp(jb, 1)) { printf(\"relro=protected\\n\"); return 0; }\n  *(int *volatile *)&pc = 0;\n\
        printf(\"relro=writable\\n\");\n  return 0;\n}\n";
    let script = "SECTIONS { .tbl : { . = ALIGN(64); KEEP(*(.tbl)) } } INSERT AFTER .data;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Lld,
        &[("m.c", main), ("tbl.ld", script)],
        &["-O1", "-pie", "m.c", "-Wl,-T,tbl.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(
                    run(target, &reference.expect("LLD 23 links")),
                    "rc=Some(0) relro=protected",
                    "{}: LLD 23",
                    target.cc
                );
            }
            let bald = bald.map(|image| run(target, &image));
            if bald.as_deref() != Ok("rc=Some(0) relro=protected") {
                failures.push(format!("{}: LLD 23 prints relro=protected; bald: {bald:?}", target.cc));
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (an `INSERT AFTER
/// .data.rel.ro` fragment that sorts a `__start_`/`__stop_` hook set by
/// priority, `hooks : { KEEP(*(SORT(hooks.*))) }`) with compiler-generated C
/// whose entries all use the default-priority `hooks` section, so the
/// script's own pattern matches nothing; found by the round-47 harness
/// (space R.gnu, ~80 configs: an INSERT description whose patterns match no
/// input and an orphan of the same name, after `.rodata`, `.tbss`,
/// `.data.rel.ro`, before `.got`/`.tdata`, -pie/-shared/-static-pie).
/// Rule: GNU ld 2.44 places the orphan `hooks` input into the script's
/// output section of the same name, at the INSERT position: `hooks` lies
/// between `.data.rel.ro` and `.dynamic`, inside PT_GNU_RELRO, so the
/// relocated function-pointer table becomes read-only. bald's GNU
/// personality moves the section to the orphan position after `.data`,
/// outside RELRO (with `INSERT AFTER .rodata` likewise after `.data`).
/// Incomplete repair of the fixed
/// audit41_empty::gnu_orphan_joins_the_insert_section_of_its_own_name, which
/// covers the case where the script's patterns match some inputs.
/// Consequence: the hook table stays writable at run time (and sits at a
/// different place than the script asks for).
/// Likely crate: GNU orphan placement against `INSERT`ed output
/// descriptions with no matched input (`crates/bald-layout-script-orphans`).
#[test]
fn gnu_orphan_joins_an_insert_section_whose_patterns_match_nothing() {
    let source = "#include <stdio.h>\ntypedef void (*hook)(void);\nstatic void h0(void) { puts(\"h0\"); }\n\
        __attribute__((section(\"hooks\"), used)) static hook a0 = h0;\nextern hook __start_hooks[], __stop_hooks[];\n\
        int counter;\nint *const pc = &counter;\n\
        int main(void) { for (hook *p = __start_hooks; p < __stop_hooks; p++) (*p)(); return *pc; }\n";
    let script = "SECTIONS { hooks : { KEEP(*(SORT(hooks.*))) } } INSERT AFTER .data.rel.ro;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Gnu,
        &[("p.c", source), ("p.ld", script)],
        &["-O1", "-pie", "p.c", "-Wl,-T,p.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert_eq!(run(target, &reference), "rc=Some(0) h0", "{}: GNU ld 2.44", target.cc);
                assert!(relro_covers(&reference, "hooks"), "{}: GNU ld 2.44 puts hooks in RELRO", target.cc);
            }
            match bald {
                Ok(image) => {
                    if !relro_covers(&image, "hooks") {
                        failures.push(format!("{}: bald's hooks section is not covered by PT_GNU_RELRO", target.cc));
                    }
                }
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: wrong-output. Input: real-script (an `INSERT AFTER .tdata`
/// fragment collecting a project's thread-local table section,
/// `.tls_tbl : { KEEP(*(.tdata.tbl)) }`) with compiler-generated C
/// (`__thread int x __attribute__((section(".tdata.tbl")))`); found by the
/// round-47 harness (space R.gnu, `-static-pie`; reproduced with `-static`).
/// Rule: GNU ld 2.44 keeps one PT_GNU_RELRO from `.tdata` through `.got`
/// (`.tdata`, the TLS table, `.init_array`, `.data.rel.ro`, `.got`) in a
/// static x86-64 or RISC-V 64 program. bald ends PT_GNU_RELRO at the first
/// page boundary after `.tdata` (0x340 or 0xc88 bytes instead of 0x4360),
/// in the middle of glibc's `.data.rel.ro`, so the rest of `.data.rel.ro` and
/// the whole `.got` are outside RELRO. Without the TLS input in the INSERT
/// section (an empty one, or the same fragment `INSERT AFTER .data`) bald
/// matches; AArch64 matches.
/// Consequence: function-pointer tables in `.data.rel.ro` and the GOT of
/// every such static program stay writable after start-up.
/// Likely crate: RELRO range of static layouts with an INSERTed TLS output
/// section (`crates/bald-layout-segments`).
#[test]
fn gnu_static_insert_of_a_tls_section_after_tdata_keeps_the_got_in_relro() {
    let source = "#include <stdio.h>\n__thread int tv = 3;\n\
        __thread int tbl __attribute__((section(\".tdata.tbl\"))) = 7;\nint counter = 5;\nint *const pc = &counter;\n\
        int main(void) { printf(\"%d %d %d\\n\", tv, tbl, *pc); return 0; }\n";
    let script = "SECTIONS { .tls_tbl : { KEEP(*(.tdata.tbl)) } } INSERT AFTER .tdata;\n";
    let mut failures = Vec::new();
    each_target(
        &TARGETS,
        Personality::Gnu,
        &[("t.c", source), ("t.ld", script)],
        &["-O1", "-static", "t.c", "-Wl,-T,t.ld"],
        |target, reference, bald| {
            if let Some(reference) = reference {
                let reference = reference.expect("GNU ld 2.44 links");
                assert_eq!(run(target, &reference), "rc=Some(0) 3 7 5", "{}: GNU ld 2.44", target.cc);
                assert!(relro_covers(&reference, ".got"), "{}: GNU ld 2.44 keeps .got in RELRO", target.cc);
            }
            match bald {
                Ok(image) => {
                    if run(target, &image) != "rc=Some(0) 3 7 5" || !relro_covers(&image, ".got") {
                        failures.push(format!("{}: bald's .got is not covered by PT_GNU_RELRO", target.cc));
                    }
                }
                Err(error) => failures.push(format!("{}: bald rejects: {error}", target.cc)),
            }
        },
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: runtime. Input: real-script (a bare-metal firmware script with
/// `MEMORY` and `PHDRS` whose first FLASH section is an optional vector or
/// table section, `.vectors : { KEEP(*(.vectors)) } > FLASH :text`) with
/// compiler-generated C that declares the section through a zero-length
/// array; found by the round-47 harness (space L.lld on AArch64, firmware
/// template: an empty input section first in a PHDRS segment; 15 configs).
/// Rule: LLD 23 starts the `text` PT_LOAD at the file offset of its first
/// non-empty content (`.text`), congruent with the address modulo the page
/// size, with `p_filesz == p_memsz`. bald takes the segment's file offset
/// from the zero-size `.vectors` section, which it places right after the
/// program headers (offset 0xb0, not congruent with 0x400000 modulo the
/// page), and stretches `p_filesz` to reach `.text` (0xf92 > `p_memsz`
/// 0x42 on x86-64; 0xff9c > 0x4c on AArch64). The GNU personality and the
/// same script without the empty section match.
/// Consequence: the image is malformed - Linux maps the wrong bytes and the
/// program crashes (x86-64 SIGSEGV), qemu-aarch64 refuses it ("Error mapping
/// file"), `readelf` reports "the segment's file size is larger than its
/// memory size"; flashing tools that copy `p_filesz` bytes copy garbage.
/// Likely crate: segment file offsets for PHDRS-assigned segments that start
/// with an empty section (`crates/bald-layout-segments`).
#[test]
fn lld_phdrs_segment_starting_with_an_empty_section_has_a_valid_file_range() {
    let source = "static long sys3(long n, long a, long b, long c) {\n#if defined(__x86_64__)\n\
        long r; __asm__ volatile(\"syscall\" : \"=a\"(r) : \"a\"(n), \"D\"(a), \"S\"(b), \"d\"(c) : \"rcx\", \"r11\", \"memory\"); return r;\n\
        #define NR_WRITE 1\n#define NR_EXIT 60\n#else\n\
        register long x8 __asm__(\"x8\") = n, x0 __asm__(\"x0\") = a, x1 __asm__(\"x1\") = b, x2 __asm__(\"x2\") = c;\n\
        __asm__ volatile(\"svc 0\" : \"+r\"(x0) : \"r\"(x8), \"r\"(x1), \"r\"(x2) : \"memory\"); return x0;\n\
        #define NR_WRITE 64\n#define NR_EXIT 93\n#endif\n}\n\
        char vectors[0] __attribute__((section(\".vectors\"), used));\nint dv = 42;\n\
        void _start(void) { char m[] = \"ok\\n\"; m[0] += dv - 42; sys3(NR_WRITE, 1, (long)m, 3); sys3(NR_EXIT, 0, 0, 0); for (;;) ; }\n";
    let script = "MEMORY\n{\n  FLASH (rx) : ORIGIN = 0x400000, LENGTH = 1M\n  RAM (rwx) : ORIGIN = 0x800000, LENGTH = 1M\n}\n\
        PHDRS\n{\n  text PT_LOAD FLAGS(5);\n  data PT_LOAD FLAGS(6);\n}\nENTRY(_start)\nSECTIONS\n{\n\
        .vectors : { KEEP(*(.vectors)) } > FLASH :text\n  .text : { *(.text .text.*) } > FLASH :text\n\
        .rodata : { *(.rodata .rodata.*) } > FLASH :text\n  .data : { *(.data .data.*) } > RAM :data\n\
        .bss : { *(.bss .bss.*) *(COMMON) } > RAM :data\n  /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame*) }\n}\n";
    let args = [
        "-O1",
        "-fno-pic",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-nostdlib",
        "-static",
        "-no-pie",
        "f.c",
        "-Wl,-T,fw.ld",
    ];
    let mut failures = Vec::new();
    each_target(
        &TARGETS[..2],
        Personality::Lld,
        &[("f.c", source), ("fw.ld", script)],
        &args,
        |target, reference, bald| {
            if let Some(reference) = reference {
                assert_eq!(run(target, &reference.expect("LLD 23 links")), "rc=Some(0) ok", "{}: LLD 23", target.cc);
            }
            match bald {
                Ok(image) => {
                    let headers = readelf(&image, "-lW");
                    let stretched = headers.lines().any(|line| {
                        let words: Vec<&str> = line.split_whitespace().collect();
                        words.first() == Some(&"LOAD") && hex(words[4]) > hex(words[5])
                    });
                    let output = run(target, &image);
                    if stretched || output != "rc=Some(0) ok" {
                        failures.push(format!(
                        "{}: LLD 23 prints ok with p_filesz <= p_memsz; bald: {output:?}, a PT_LOAD with filesz > memsz: {stretched}",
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
