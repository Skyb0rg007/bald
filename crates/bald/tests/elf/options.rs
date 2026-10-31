#![cfg(not(windows))]

//! ELF end-to-end tests: options.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{assert_success, with_bald};
use bald_test_support_elf::elf_metadata::{link_order_table, static_symbol_names};
use bald_test_support_elf::elf_script::{load_segments, section_table, symbol_value, system_ld};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Flags for C fixtures whose functions each get a section of their own.
const FUNCTION_SECTIONS: &[&str] = &[
    "-O1",
    "-ffunction-sections",
    "-fno-pic",
    "-fno-asynchronous-unwind-tables",
];

fn section_names(image: &Path) -> Vec<String> {
    section_table(image)
        .into_iter()
        .map(|(n, _, _)| n)
        .collect()
}

/// `bald --no-fork -r -o <output> <inputs>`, asserting success.
fn bald_relocatable(output: &Path, inputs: &[PathBuf]) {
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-r", "-o"])
            .arg(output)
            .args(inputs),
        "bald -r",
    );
}

#[test]
fn cli_errors_expose_stable_categories() {
    let run = |args: &[&OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(args)
            .output()
            .unwrap()
    };
    let category = |output: &Output, expected: &str| {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("error[{expected}]")),
            "wrong error category in: {stderr}"
        );
    };

    category(
        &run(&[OsStr::new("--definitely-not-a-bald-option")]),
        "invalid-invocation",
    );

    let t = TestDir::new();
    let missing = t.path("missing.o");
    let output = t.path("out");
    category(
        &run(&[missing.as_os_str(), OsStr::new("-o"), output.as_os_str()]),
        "environment",
    );

    let missing_version = t.path("missing.version");
    category(
        &run(&[OsStr::new("--version-script"), missing_version.as_os_str()]),
        "environment",
    );

    let script = t.path("script.ld");
    std::fs::write(&script, "INCLUDE missing.inc\n").unwrap();
    category(&run(&[OsStr::new("-T"), script.as_os_str()]), "environment");

    category(
        &run(&[
            OsStr::new("--pdb=side.pdb"),
            missing.as_os_str(),
            OsStr::new("-o"),
            output.as_os_str(),
        ]),
        "invalid-invocation",
    );

    // TARGET(binary) is supported; with no INPUT it is an empty link.
    let target = t.path("target.ld");
    std::fs::write(&target, "TARGET(binary)\n").unwrap();
    category(
        &run(&[OsStr::new("-T"), target.as_os_str()]),
        "invalid-invocation",
    );

    let malformed = t.path("malformed.o");
    std::fs::write(&malformed, b"not an object").unwrap();
    let invalid_workers = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg(&malformed)
        .arg("-o")
        .arg(&output)
        .env("RAYON_NUM_THREADS", "not-a-number")
        .output()
        .unwrap();
    category(&invalid_workers, "invalid-invocation");
    assert!(String::from_utf8_lossy(&invalid_workers.stderr).contains("RAYON_NUM_THREADS"));

    category(
        &run(&[malformed.as_os_str(), OsStr::new("-o"), output.as_os_str()]),
        "malformed-input",
    );

    let malformed_script = t.path("malformed-script.ld");
    std::fs::write(&malformed_script, "GROUP(a.o AS_NEEDED(libx.so)").unwrap();
    let malformed_script_error = run(&[
        malformed_script.as_os_str(),
        OsStr::new("-o"),
        output.as_os_str(),
    ]);
    category(&malformed_script_error, "malformed-input");
    let stderr = String::from_utf8_lossy(&malformed_script_error.stderr);
    assert!(
        stderr.contains("invalid linker script") && stderr.contains("expected"),
        "linker-script diagnostic was lost: {stderr}"
    );

    // An input script's INCLUDE is read as a -T script's is, so a missing
    // file is an environment error there too.
    let including_script = t.path("including-script.ld");
    std::fs::write(&including_script, "INCLUDE child.ld").unwrap();
    let including_script_error = run(&[
        including_script.as_os_str(),
        OsStr::new("-o"),
        output.as_os_str(),
    ]);
    category(&including_script_error, "environment");

    let malformed_version = t.path("malformed.version");
    std::fs::write(&malformed_version, "VERSION { global:").unwrap();
    category(
        &run(&[
            OsStr::new("--version-script"),
            malformed_version.as_os_str(),
        ]),
        "malformed-input",
    );
}

/// `--audit`, `--depaudit`, `--filter` and `--auxiliary` are requests to the
/// loader, and the linker's job is to carry them into .dynamic.
#[test]
fn audit_and_filter_names_reach_the_dynamic_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("a.c");
    std::fs::write(&src, "int afn(void){return 1;}\n").unwrap();
    let so = t.path("a.so");
    output_ok(
        with_bald("gcc", &t)
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .args([
                "-Wl,--audit=libaudit.so",
                "-Wl,--depaudit=libdepaudit.so",
                "-Wl,--filter=libreal.so",
                "-Wl,--auxiliary=libaux.so",
            ]),
        "gcc",
    );
    let text = readelf_stdout(&["-dW"], &so);
    for (tag, name) in [
        ("AUDIT", "libaudit.so"),
        ("DEPAUDIT", "libdepaudit.so"),
        ("FILTER", "libreal.so"),
        ("AUXILIARY", "libaux.so"),
    ] {
        assert!(
            text.lines().any(|l| l.contains(tag) && l.contains(name)),
            "no {tag} for {name}:\n{text}"
        );
    }
}

/// An executable stack and an RWX segment are reported by default, silenced
/// on request, and fatal on request.
#[test]
fn executable_stack_and_rwx_segments_are_reported() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "es.s",
        ".globl _start\n.section .note.GNU-stack,\"x\",@progbits\n.text\n_start:\n ret\n",
        &[],
    );
    let (_, out) = t.link(&[]);
    let stderr = assert_success(&out);
    assert!(stderr.contains("requires executable stack"), "{stderr}");
    let (_, out) = t.link(&["--no-warn-execstack"]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("executable stack"));
    // Asking for it is not a surprise, so it is not reported.
    let (_, out) = t.link(&["-z", "execstack"]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("executable stack"));
    let (_, out) = t.link(&["--error-execstack"]);
    assert!(
        !out.status.success(),
        "--error-execstack must fail the link"
    );

    // An RWX LOAD segment: a script that packs code and data into one page.
    let mut t2 = TestDir::new();
    t2.compile(
        "rwx.c",
        "int d = 5;\nvoid _start(void){}\n",
        &["-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = t2.path("rwx.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .all : { *(.text*) *(.data*) }\n}\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();
    let (_, out) = t2.link(&["-T", &sc]);
    let stderr = assert_success(&out);
    assert!(!stderr.contains("RWX permissions"), "{stderr}");
    let (_, out) = t2.link(&["-T", &sc, "--warn-rwx-segments"]);
    let stderr = assert_success(&out);
    assert!(stderr.contains("RWX permissions"), "{stderr}");
    let (_, out) = t2.link(&["-T", &sc, "-w"]);
    assert!(
        out.stderr.is_empty(),
        "-w must silence it: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, out) = t2.link(&["-T", &sc, "--error-rwx-segments"]);
    assert!(
        !out.status.success(),
        "--error-rwx-segments must fail the link"
    );
    // A PHDRS command decides the LOADs written, and so what is checked:
    // code and data on one page in two LOADs are no RWX segment, and one
    // LOAD declared RWX is, whatever the sections in it.
    for (flags, rwx) in [
        ("FLAGS(5); data PT_LOAD FLAGS(6)", false),
        ("FLAGS(7)", true),
    ] {
        let data = if rwx { ":text" } else { ":data" };
        std::fs::write(
            &script,
            format!(
                "PHDRS {{ text PT_LOAD {flags}; }}\nSECTIONS {{ . = 0x400000;\n\
                 .text : {{ *(.text*) }} :text\n.data : {{ *(.data*) }} {data} }}\n"
            ),
        )
        .unwrap();
        let (_, out) = t2.link(&["-T", &sc, "--error-rwx-segments"]);
        assert_eq!(
            !out.status.success(),
            rwx,
            "{flags}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `--ignore-unresolved-symbol` excuses one name, and `--verbose` reports
/// the files the link opened.
#[test]
fn ignore_unresolved_symbol_and_verbose_opens() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "iu.s",
        ".globl _start\n_start:\n call missing\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let (_, out) = t.link(&[]);
    assert!(!out.status.success());
    let (exe, out) = t.link(&["--ignore-unresolved-symbol=missing"]);
    assert!(
        out.status.success(),
        "the excused symbol still failed the link:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(exe.exists());
    // Another name is still an error, so the excuse is not a blanket one.
    let (_, out) = t.link(&["--ignore-unresolved-symbol=something_else"]);
    assert!(!out.status.success());

    let (_, out) = t.link(&["--ignore-unresolved-symbol=missing", "--verbose"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("attempt to open"), "{stderr}");
    assert!(stderr.contains("iu.o"), "{stderr}");
}

/// `-u name` roots a name without requiring it, but does not excuse an
/// object's own reference to it (GNU ld and lld report both).
#[test]
fn undefined_option_does_not_excuse_a_real_reference() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".globl _start\n_start: ret\n.data\n.quad s1\n", &[]);
    let (_, out) = t.link(&["-u", "s1"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("undefined symbol: s1\n>>> referenced by"),
        "{stderr}"
    );
    // Alone, a -u name may stay undefined.
    let mut alone = TestDir::new();
    alone.compile("a.s", ".globl _start\n_start: ret\n", &[]);
    let (_, out) = alone.link(&["-u", "s1"]);
    assert_success(&out);
}

/// `-N`/`-n`: the compact layouts a boot image asks for — one LOAD segment,
/// with `-n` still starting data on a page and `-N` packing it right behind
/// the text, exactly as ld arranges them.
#[test]
fn omagic_and_nmagic_produce_one_compact_segment() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "nm.s",
        ".globl _start\n.text\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n.data\nd: .quad 7\n",
        &[],
    );
    let plain = load_segments(&t.link_ok(&[]));
    assert!(
        plain.len() >= 2,
        "the ordinary layout separates permissions"
    );

    for flag in ["-N", "--omagic", "-n", "--nmagic"] {
        let exe = t.link_ok(&[flag]);
        let segs = load_segments(&exe);
        assert_eq!(segs.len(), 1, "{flag} must produce one LOAD: {segs:x?}");
        let r = run(&exe);
        assert_eq!(r.status.code(), Some(0), "{flag}: the program did not run");
        let hdrs = readelf_stdout(&["-lW"], &exe);
        let load = hdrs
            .lines()
            .find(|l| l.trim_start().starts_with("LOAD"))
            .unwrap();
        assert!(load.contains("RWE"), "{flag}: {load}");
        assert!(
            load.trim_end().ends_with("0x1"),
            "{flag} must not claim page alignment: {load}"
        );
    }
    // -n keeps data on its own page inside that segment; -N does not, which
    // is the whole difference between them.
    let (nmagic, omagic) = (
        load_segments(&t.link_ok(&["-n"])),
        load_segments(&t.link_ok(&["-N"])),
    );
    assert!(
        nmagic[0].3 > omagic[0].3,
        "-n should be the larger image: {nmagic:x?} vs {omagic:x?}"
    );
    assert!(
        omagic[0].3 < 0x1000,
        "-N should pack the image: {omagic:x?}"
    );
}

/// `--` ends the options: what follows is a file even if it starts with a
/// dash, and `-Bgroup` reaches DT_FLAGS_1.
#[test]
fn end_of_options_and_group_flag() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile("eo.s", ".globl _start\n_start:\n ret\n", &[]);
    // A file whose name begins with a dash: only `--` can name it.
    let dashed = t.dir.path().join("-weird.o");
    std::fs::copy(&obj, &dashed).unwrap();
    let exe = t.path("eo.out");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(t.dir.path())
            .args(["--no-fork", "-e", "_start", "-o"])
            .arg(&exe)
            .args(["--", "-weird.o"]),
        "bald",
    );

    let t2 = TestDir::new();
    let src = t2.path("g.c");
    std::fs::write(&src, "int gfn(void){return 1;}\n").unwrap();
    let so = t2.path("g.so");
    output_ok(
        with_bald("gcc", &t2)
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .arg("-Wl,-Bgroup"),
        "gcc",
    );
    let d = readelf_stdout(&["-dW"], &so);
    assert!(
        d.contains("GROUP"),
        "-Bgroup did not reach DT_FLAGS_1:\n{d}"
    );
}

/// lld's `--print-icf-sections`, `--keep-unique`, `--no-rosegment` and
/// `--spare-program-headers`.
#[test]
fn icf_reporting_keep_unique_and_segment_shaping() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "icf.c",
        "int twin_a(int x){ return x*3+1; }\n\
         int twin_b(int x){ return x*3+1; }\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        FUNCTION_SECTIONS,
    );
    let (exe, out) = t.link(&["--icf=all", "--print-icf-sections"]);
    assert_success(&out);
    let report = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(report.contains("selected section"), "{report}");
    assert!(
        report.contains(".text.twin_a") && report.contains(".text.twin_b"),
        "the twins did not fold:\n{report}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // --keep-unique holds one of them back.
    let (_, out) = t.link(&["--icf=all", "--print-icf-sections", "--keep-unique=twin_b"]);
    assert_success(&out);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        !report.contains("twin_b"),
        "--keep-unique did not keep it: {report}"
    );

    // Segment shaping needs read-only data to form a separate R segment.
    t.compile("shaping.s", ".section .rodata\n.long 1\n", &[]);
    let plain = load_segments(&t.link_ok(&[]));
    let merged = load_segments(&t.link_ok(&["--no-rosegment"]));
    assert!(
        merged.len() < plain.len(),
        "--no-rosegment did not merge anything: {plain:x?} -> {merged:x?}"
    );
    let exe = t.link_ok(&["--spare-program-headers=3"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let text = readelf_stdout(&["-lW"], &exe);
    assert_eq!(
        text.lines()
            .filter(|l| l.trim_start().starts_with("NULL"))
            .count(),
        3,
        "no room left for a post-link tool:\n{text}"
    );
}

#[test]
fn excessive_spare_program_headers_are_rejected() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    for count in [u16::MAX as u64, u64::MAX] {
        let (_, out) = t.link(&["--no-fork", &format!("--spare-program-headers={count}")]);
        assert!(!out.status.success(), "count {count} unexpectedly linked");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("program-header count") || error.contains("too many program headers"),
            "count {count}: {error}"
        );
    }
}

/// A SHF_LINK_ORDER table (`-fpatchable-function-entry`) follows the order
/// of the functions it describes, and keeps its flag and `sh_link`.
#[test]
fn link_order_sections_follow_what_they_describe() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "pf.c",
        "__attribute__((patchable_function_entry(2))) int zzz(int x){return x+1;}\n\
         __attribute__((patchable_function_entry(2))) int aaa(int x){return x+2;}\n\
         __attribute__((patchable_function_entry(2))) int mmm(int x){return x+3;}\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        FUNCTION_SECTIONS,
    );
    // The compiler has to have produced the thing under test.
    let secs = readelf_stdout(&["-SW"], &obj);
    if !secs.contains("__patchable_function_entries") {
        eprintln!("skipping: this compiler does not emit __patchable_function_entries");
        return;
    }

    // A script that sorts the functions by name — the case where the natural
    // input order and the output order of the text disagree.
    let script = t.path("sort.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text) *(SORT_BY_NAME(.text.*)) }\n\
         \x20 __patchable_function_entries : { KEEP(*(__patchable_function_entries)) }\n\
         \x20 .data : { *(.data*) }\n}\n",
    )
    .unwrap();
    for args in [vec![], vec!["-T", script.to_str().unwrap()]] {
        let exe = t.link_ok(&args);
        let table = link_order_table(&exe);
        assert!(table.len() >= 3, "no table in the output: {table:x?}");
        let mut sorted = table.clone();
        sorted.sort();
        assert_eq!(
            table, sorted,
            "the entries do not follow the functions ({args:?}): {table:x?}"
        );
        // And the header says what it is, pointing at the section it
        // describes — as ld's does.
        let text = readelf_stdout(&["-SW"], &exe);
        let row = text
            .lines()
            .find(|l| l.contains("__patchable_function_entries"))
            .expect("no such section");
        assert!(row.contains("WAL"), "SHF_LINK_ORDER was dropped: {row}");
        let link: usize = row.split_whitespace().nth_back(2).unwrap().parse().unwrap();
        let target = text
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("[{link:2}]")))
            .unwrap_or_default();
        assert!(
            target.contains(".text"),
            "sh_link does not name .text: {target}"
        );
    }
}

/// SHF_EXCLUDE sections are dropped from a final link, and a
/// `.gnu.warning.SYM` message reaches whoever references SYM.
#[test]
fn excluded_sections_are_dropped_and_warnings_delivered() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj(
        "lib.s",
        ".section .excluded,\"e\",@progbits\n\
         .quad 0xdeadbeef\n\
         .section .gnu.warning.oldfunc,\"\",@progbits\n\
         .ascii \"oldfunc is deprecated\"\n\
         .text\n.globl oldfunc\noldfunc: ret\n",
        &[],
    );
    t.compile(
        "use.s",
        ".globl _start\n_start:\n call oldfunc\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );

    let (exe, out) = t.link(&[lib.to_str().unwrap()]);
    let stderr = assert_success(&out);
    assert_eq!(run(&exe).status.code(), Some(0));
    assert!(
        stderr.contains("oldfunc is deprecated"),
        "the warning was not delivered: {stderr}"
    );
    let names = section_names(&exe);
    assert!(!names.iter().any(|n| n == ".excluded"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with(".gnu.warning")),
        "{names:?}"
    );

    // A link that does not reference the symbol hears nothing.
    let mut t2 = TestDir::new();
    t2.compile("q.s", ".globl _start\n_start:\n ret\n", &[]);
    let (_, out) = t2.link(&[lib.to_str().unwrap()]);
    let stderr = assert_success(&out);
    assert!(
        !stderr.contains("deprecated"),
        "warned about a symbol nobody referenced: {stderr}"
    );

    // A relocatable output keeps both for the link that consumes it.
    let obj = t.path("rel.o");
    bald_relocatable(&obj, &[lib]);
    let names = section_names(&obj);
    assert!(names.iter().any(|n| n == ".excluded"), "{names:?}");
    assert!(
        names.iter().any(|n| n == ".gnu.warning.oldfunc"),
        "{names:?}"
    );
}

/// `.gnu.linkonce.*`: the first section of a name wins and the rest are
/// discarded, like a COMDAT group.
#[test]
fn gnu_linkonce_sections_deduplicate_by_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Each copy returns a different value, so the survivor is visible.
    let [one, two] = [("one.s", 11), ("two.s", 22)].map(|(name, value)| {
        t.obj(
            name,
            &format!(
                ".section .gnu.linkonce.t.dup,\"ax\",@progbits\n\
                 .globl dup_fn\ndup_fn: mov ${value}, %eax\n ret\n"
            ),
            &[],
        )
    });
    t.compile(
        "main.s",
        ".globl _start\n_start:\n call dup_fn\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let exe = t.link_ok(&[one.to_str().unwrap(), two.to_str().unwrap()]);
    assert_eq!(run(&exe).status.code(), Some(11));
    // As in ld's default script, `.gnu.linkonce.t.*` joins .text.
    let secs = section_table(&exe);
    assert!(
        !secs.iter().any(|(n, _, _)| n.starts_with(".gnu.linkonce")),
        "{secs:?}"
    );
}

/// A legacy `.ctors` constructor runs: as in ld, `.ctors` is folded into
/// `.init_array`, the only table the C runtime walks.
#[test]
fn legacy_ctors_entries_run() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("c.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         static void legacy_ctor(void){ printf(\"legacy ran\\n\"); }\n\
         static void (*const p)(void) __attribute__((section(\".ctors\"), used, aligned(8)))\n\
           = legacy_ctor;\n\
         int main(void){ printf(\"main\\n\"); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("c.out");
    output_ok(
        with_bald("gcc", &t).args(["-O1", "-o"]).arg(&exe).arg(&src),
        "gcc",
    );
    let r = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&r.stdout),
        "legacy ran\nmain\n",
        "the .ctors entry did not run"
    );
    let text = readelf_stdout(&["-SW"], &exe);
    assert!(!text.contains(".ctors"), "{text}");
    let row = text
        .lines()
        .find(|l| l.contains(".init_array"))
        .expect("no .init_array");
    assert!(row.contains("INIT_ARRAY"), "{row}");
}

#[test]
fn legacy_constructor_and_destructor_contributions_reverse_their_entries() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    for section in [".ctors", ".ctors.65335", ".dtors", ".dtors.65335"] {
        let mut t = TestDir::new();
        let source = format!(
            "#include <stdio.h>\n\
             void legacy_first(void){{ puts(\"first\"); }}\n\
             void legacy_second(void){{ puts(\"second\"); }}\n\
             void (*const entries[])(void) __attribute__((section(\"{section}\"), used, aligned(8)))\n\
               = {{legacy_first, legacy_second}};\n\
             int main(void){{ puts(\"main\"); return 0; }}\n"
        );
        let object = t.compile("legacy.c", &source, &["-O1"]);
        let partial = t.path("partial.o");
        bald_relocatable(&partial, std::slice::from_ref(&object));
        for input in [&object, &partial] {
            for flags in [
                vec!["-static"],
                vec!["-no-pie"],
                vec!["-pie"],
                vec!["-pie", "-Wl,--pack-dyn-relocs=relr"],
                vec!["-pie", "-Wl,--no-apply-dynamic-relocs"],
                vec!["-pie", "-Wl,--emit-relocs"],
            ] {
                let expected = if section.starts_with(".ctors") {
                    "second\nfirst\nmain\n"
                } else {
                    "main\nfirst\nsecond\n"
                };
                let reference = t.path("reference");
                output_ok(
                    Command::new("gcc")
                        .arg(input)
                        .args(&flags[..1])
                        .arg("-o")
                        .arg(&reference),
                    "GNU reference link",
                );
                assert_eq!(String::from_utf8_lossy(&run(&reference).stdout), expected);
                let exe = t.path("legacy");
                output_ok(
                    with_bald("gcc", &t)
                        .arg(input)
                        .args(&flags)
                        .arg("-o")
                        .arg(&exe),
                    "Bald legacy link",
                );
                let output = run(&exe);
                assert!(output.status.success(), "{section} {flags:?}: {output:?}");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout),
                    expected,
                    "{section} {flags:?}"
                );
                if flags.contains(&"-Wl,--emit-relocs") {
                    let relocs = readelf_stdout(&["-rW"], &exe);
                    let symbol = |name| symbol_value(&exe, name).unwrap();
                    let first = symbol("legacy_first");
                    let second = symbol("legacy_second");
                    let entries = symbol("entries");
                    for (site, target) in [(entries, second), (entries + 8, first)] {
                        assert!(
                            relocs.lines().any(|line| {
                                let words: Vec<_> = line.split_whitespace().collect();
                                words.len() >= 5
                                    && words[2] == "R_X86_64_64"
                                    && u64::from_str_radix(words[0], 16) == Ok(site)
                                    && u64::from_str_radix(words[3], 16) == Ok(target)
                            }),
                            "missing reversed relocation {site:#x} -> {target:#x}: {relocs}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn legacy_arrays_in_shared_libraries_reverse_symbolic_relocation_sites() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let client = t.compile("loader.c", "#include <dlfcn.h>\n#include <stdio.h>\n\
        int main(int argc, char **argv){ if(!dlopen(argv[1], RTLD_NOW)) return 1; puts(\"main\"); return 0; }\n", &[]);
    let loader = t.path("loader");
    output_ok(
        Command::new("gcc")
            .arg(&client)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader),
        "loader link",
    );
    for section in [".ctors", ".dtors"] {
        let object = t.compile("shared_legacy.c", &format!(
            "#include <stdio.h>\n\
             void first(void){{ puts(\"first\"); }}\n\
             void second(void){{ puts(\"second\"); }}\n\
             void (*const entries[])(void) __attribute__((section(\"{section}\"), used, aligned(8))) = {{first,second}};\n"
        ), &["-fPIC", "-O1"]);
        let expected = if section == ".ctors" {
            "second\nfirst\nmain\n"
        } else {
            "main\nfirst\nsecond\n"
        };
        for flags in [
            vec![],
            vec!["-Wl,--no-apply-dynamic-relocs"],
            vec!["-Wl,--emit-relocs"],
        ] {
            let library = t.path("libshared_legacy.so");
            output_ok(
                with_bald("gcc", &t)
                    .arg("-shared")
                    .arg(&object)
                    .args(&flags)
                    .arg("-o")
                    .arg(&library),
                "shared legacy link",
            );
            let relocations = readelf_stdout(&["-rW"], &library);
            assert!(
                relocations.contains("R_X86_64_64"),
                "test must exercise symbolic dynamic relocations: {relocations}"
            );
            let output = Command::new(&loader).arg(&library).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                expected,
                "{section} {flags:?}"
            );
        }
    }
}

/// `--symbol-ordering-file`: the sections defining the listed symbols go
/// first, in that order.
#[test]
fn symbol_ordering_file_places_the_named_sections_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "o.c",
        "int fn_a(void){return 1;}\n\
         int fn_b(void){return 2;}\n\
         int fn_c(void){return 3;}\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        FUNCTION_SECTIONS,
    );
    let plain = t.link_ok(&[]);
    let addr = |exe: &Path, name: &str| symbol_value(exe, name).unwrap();
    assert!(
        addr(&plain, "fn_a") < addr(&plain, "fn_b"),
        "expected input order"
    );

    let list = t.path("order.txt");
    std::fs::write(&list, "# hot first\nfn_c\nfn_a\nfn_b\n").unwrap();
    let ordered = t.link_ok(&[&format!("--symbol-ordering-file={}", list.display())]);
    assert_eq!(run(&ordered).status.code(), Some(0));
    let (a, b, c) = (
        addr(&ordered, "fn_a"),
        addr(&ordered, "fn_b"),
        addr(&ordered, "fn_c"),
    );
    assert!(c < a && a < b, "wrong order: c={c:#x} a={a:#x} b={b:#x}");

    // A name nothing defines is reported when asked about, and ignored
    // otherwise.
    std::fs::write(&list, "fn_c\nnot_a_symbol\n").unwrap();
    let (_, out) = t.link(&[
        &format!("--symbol-ordering-file={}", list.display()),
        "--warn-symbol-ordering",
    ]);
    let stderr = assert_success(&out);
    assert!(stderr.contains("not_a_symbol"), "{stderr}");
    let (_, out) = t.link(&[&format!("--symbol-ordering-file={}", list.display())]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("not_a_symbol"),
        "silent unless asked: {stderr}"
    );
}

/// `--start-lib`/`--end-lib`: objects that join the link only if they
/// resolve something, the way archive members do.
#[test]
fn start_lib_objects_are_taken_only_when_needed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let used = t.obj("used.c", "int helper(void){ return 5; }\n", &["-fno-pic"]);
    let unused = t.obj(
        "unused.c",
        "int never_called(void){ return 6; }\nint unused_global = 42;\n",
        &["-fno-pic"],
    );
    t.compile(
        "m.c",
        "extern int helper(void);\n\
         void _start(void){ __asm__ volatile(\"mov %0,%%edi; mov $60,%%eax; syscall\"\n\
                            :: \"r\"(helper()) : \"edi\",\"eax\"); }\n",
        &["-O1", "-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let exe = t.link_ok(&[
        "--start-lib",
        used.to_str().unwrap(),
        unused.to_str().unwrap(),
        "--end-lib",
    ]);
    assert_eq!(
        run(&exe).status.code(),
        Some(5),
        "the needed object was not taken"
    );
    let names = static_symbol_names(&exe);
    assert!(names.iter().any(|n| n == "helper"), "{names:?}");
    assert!(
        !names.iter().any(|n| n == "never_called"),
        "an unreferenced --start-lib object was linked in: {names:?}"
    );

    // --whole-archive applies to archives only: the objects stay lazy, as
    // in ld.lld 23 (`lazy` is set for objects whatever --whole-archive
    // says) and gold. bald linked them all.
    let whole = [
        "--whole-archive",
        "--start-lib",
        used.to_str().unwrap(),
        unused.to_str().unwrap(),
        "--end-lib",
        "--no-whole-archive",
    ];
    let exe = t.link_ok(&whole);
    assert_eq!(run(&exe).status.code(), Some(5));
    let names = static_symbol_names(&exe);
    assert!(!names.iter().any(|n| n == "never_called"), "{names:?}");
    let reference = t.path("whole-lld");
    let mut lld = bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld);
    output_ok(
        lld.args(&t.objects).args(whole).arg("-o").arg(&reference),
        "ld.lld",
    );
    let names = static_symbol_names(&reference);
    assert!(!names.iter().any(|n| n == "never_called"), "{names:?}");

    // A linker script's objects there stay lazy too, as in lld: bald
    // linked them all.
    let script = t.path("lazy.ld");
    std::fs::write(
        &script,
        format!("INPUT({} {})\n", used.display(), unused.display()),
    )
    .unwrap();
    let exe = t.link_ok(&["--start-lib", script.to_str().unwrap(), "--end-lib"]);
    assert_eq!(run(&exe).status.code(), Some(5));
    let names = static_symbol_names(&exe);
    assert!(!names.iter().any(|n| n == "never_called"), "{names:?}");
    // So do a `-T` script's, with or without a SECTIONS command, as in lld.
    let sections = t.path("lazy-sections.ld");
    std::fs::write(
        &sections,
        format!(
            "ENTRY(_start)\nINPUT({} {})\nSECTIONS {{ . = 0x400000; .text : {{ *(.text*) }} }}\n",
            used.display(),
            unused.display()
        ),
    )
    .unwrap();
    for script in [&script, &sections] {
        let exe = t.link_ok(&["--start-lib", "-T", script.to_str().unwrap(), "--end-lib"]);
        assert_eq!(run(&exe).status.code(), Some(5), "{}", script.display());
        let names = static_symbol_names(&exe);
        assert!(!names.iter().any(|n| n == "never_called"), "{names:?}");
    }

    // An archive or shared library between them links as it would outside,
    // as in lld: named, or found by `-l`.
    let archive = t.archive("libhelper.a", &[&used, &unused], "rcs");
    t.objects.pop();
    let dir = t.path("");
    for args in [
        vec!["--start-lib", archive.to_str().unwrap(), "--end-lib"],
        vec![
            "-L",
            dir.to_str().unwrap(),
            "--start-lib",
            "-lhelper",
            "--end-lib",
        ],
    ] {
        let exe = t.link_ok(&args);
        assert_eq!(run(&exe).status.code(), Some(5), "{args:?}");
        let names = static_symbol_names(&exe);
        assert!(!names.iter().any(|n| n == "never_called"), "{names:?}");
    }
    let pic = t.obj("pic.c", "int helper(void){ return 5; }\n", &["-fPIC"]);
    let library = t.path("libhelper.so");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-shared", "-soname", "libhelper.so", "-o"])
            .arg(&library)
            .arg(&pic),
        "bald -shared",
    );
    let exe = t.link_ok(&["--start-lib", library.to_str().unwrap(), "--end-lib"]);
    let dynamic = readelf_stdout(&["-dW"], &exe);
    assert!(dynamic.contains("[libhelper.so]"), "{dynamic}");
}

/// ld.lld 23 refuses `--start-lib` inside `--start-group` and the other
/// misplaced brackets (`--start-lib` opens a group of its own there), and
/// so does bald run as ld.lld; the GNU-style driver keeps accepting them.
#[test]
fn ld_lld_refuses_misplaced_start_lib_brackets() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj("lib.s", ".globl f\nf: ret\n", &[]);
    t.compile("m.s", ".globl _start\n_start: call f\n ret\n", &[]);
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &bald_lld).unwrap();
    let lib = lib.to_str().unwrap();
    let cases: [(&[&str], &str); 4] = [
        (
            &[
                "--start-group",
                "--start-lib",
                lib,
                "--end-lib",
                "--end-group",
            ],
            "may not nest --start-lib in --start-group",
        ),
        (
            &[
                "--start-lib",
                "--start-group",
                lib,
                "--end-group",
                "--end-lib",
            ],
            "nested --start-group",
        ),
        (
            &["--start-lib", "--start-lib", lib, "--end-lib", "--end-lib"],
            "nested --start-lib",
        ),
        (&[lib, "--end-lib"], "stray --end-lib"),
    ];
    for (args, message) in cases {
        let reference = bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld)
            .args(&t.objects)
            .args(args)
            .arg("-o")
            .arg(t.path("lld.out"))
            .output()
            .unwrap();
        assert!(!reference.status.success(), "ld.lld linked {args:?}");
        let out = Command::new(&bald_lld)
            .args(&t.objects)
            .args(args)
            .arg("-o")
            .arg(t.path("bald.out"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(message),
            "{args:?}: {stderr}"
        );
        assert!(
            String::from_utf8_lossy(&reference.stderr).contains(message),
            "{args:?}"
        );
    }
    // The GNU-style driver has no such rule.
    t.link_ok(&[
        "--start-group",
        "--start-lib",
        lib,
        "--end-lib",
        "--end-group",
    ]);
}

/// `--unique=PATTERN`: every input section matching the pattern gets an
/// output section of its own instead of being merged with its namesakes.
#[test]
fn unique_pattern_keeps_matching_sections_apart() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("m.s", ".globl _start\n.text\n_start: ret\n", &[]);
    t.compile("a.s", ".section .mine,\"a\",@progbits\n.quad 1\n", &[]);
    t.compile("b.s", ".section .mine,\"a\",@progbits\n.quad 2\n", &[]);

    let merged = section_table(&t.link_ok(&["-e", "_start"]));
    assert_eq!(
        merged.iter().filter(|(n, _, _)| n == ".mine").count(),
        1,
        "by default the two .mine sections are one"
    );

    let split = section_table(&t.link_ok(&["-e", "_start", "--unique=.mine"]));
    let mine: Vec<_> = split.iter().filter(|(n, _, _)| n == ".mine").collect();
    assert_eq!(mine.len(), 2, "--unique did not split them: {split:?}");
    assert!(mine.iter().all(|(_, _, size)| *size == 8), "{mine:?}");

    // Bare --unique splits orphans, which `.mine` is (see
    // `unique_splits_orphan_sections_and_nothing_else`).
    let bare = section_table(&t.link_ok(&["-e", "_start", "--unique"]));
    assert_eq!(
        bare.iter().filter(|(n, _, _)| n == ".mine").count(),
        2,
        "bare --unique did not split the orphans: {bare:?}"
    );
}

/// `--orphan-handling=discard` drops the sections a script never named —
/// the same set ld drops, and no more.
#[test]
fn orphan_handling_discard_drops_what_the_script_did_not_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "d.c",
        "__attribute__((section(\".junk\"))) int j = 3;\n\
         int d = 7;\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        &["-g", "-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = t.path("d.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text*) }\n  .data : { *(.data*) }\n}\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();

    let kept = section_names(&t.link_ok(&["-T", &sc]));
    assert!(kept.iter().any(|n| n == ".junk"), "{kept:?}");
    assert!(kept.iter().any(|n| n.starts_with(".debug")), "{kept:?}");

    let exe = t.link_ok(&["-T", &sc, "--orphan-handling=discard"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let left = section_names(&exe);
    for gone in [".junk", ".comment"] {
        assert!(!left.iter().any(|n| n == gone), "{gone} survived: {left:?}");
    }
    assert!(!left.iter().any(|n| n.starts_with(".debug")), "{left:?}");
    // What the script did name, and the linker's own tables, stay.
    for name in [".text", ".data", ".symtab", ".strtab", ".shstrtab"] {
        assert!(
            left.iter().any(|n| n == name),
            "{name} is missing: {left:?}"
        );
    }

    // Without a SECTIONS script there are no orphans to report.
    let (_, out) = t.link(&["-e", "_start", "--orphan-handling=discard"]);
    let stderr = assert_success(&out);
    assert!(!stderr.contains("nothing to act on"), "{stderr}");
}

/// `--reverse-sections` and `--shuffle-sections[=SEED]` reorder input
/// sections, and the program still runs.
#[test]
fn reverse_and_shuffle_sections_change_order_but_not_the_program() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "r.c",
        "int fa(void){return 1;}\nint fb(void){return 2;}\n\
         int fc(void){return 3;}\nint fd(void){return 4;}\n\
         void _start(void){ int s = fa()+fb()+fc()+fd();\n\
           __asm__ volatile(\"mov %0,%%edi; mov $60,%%eax; syscall\" :: \"r\"(s-10)\n\
                            : \"edi\",\"eax\"); }\n",
        FUNCTION_SECTIONS,
    );
    let order = |exe: &Path| function_order(exe, &["fa", "fb", "fc", "fd"]);
    let plain = t.link_ok(&[]);
    assert_eq!(run(&plain).status.code(), Some(0));
    let input_order = order(&plain);

    let reversed = t.link_ok(&["--reverse-sections"]);
    assert_eq!(
        run(&reversed).status.code(),
        Some(0),
        "the reversed image did not run"
    );
    let mut want = input_order;
    want.reverse();
    assert_eq!(order(&reversed), want);

    // A seed is reproducible...
    let a = t.link_ok(&["--shuffle-sections=7"]);
    assert_eq!(run(&a).status.code(), Some(0));
    let b = t.link_ok(&["--shuffle-sections=7"]);
    assert_eq!(
        order(&a),
        order(&b),
        "the same seed must give the same link"
    );
    // ...and varies the order: two seeds may agree by chance, five should not.
    let mut orders = vec![order(&a)];
    for seed in [1u32, 2, 3, 99] {
        let exe = t.link_ok(&[&format!("--shuffle-sections={seed}")]);
        assert_eq!(run(&exe).status.code(), Some(0), "seed {seed} did not run");
        orders.push(order(&exe));
    }
    assert!(
        orders.iter().any(|o| *o != orders[0]),
        "every seed gave the same order: {orders:?}"
    );
}

/// lld's `--shuffle-sections=GLOB=SEED`: only the sections the glob names
/// move, among the places they hold; a seed of -1 reverses them.
#[test]
fn shuffle_sections_by_glob_moves_only_matching_sections() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "r.c",
        "int fa(void){return 1;}\nint gb(void){return 2;}\n\
         int fc(void){return 3;}\nint gd(void){return 4;}\n\
         void _start(void){ int s = fa()+gb()+fc()+gd();\n\
           __asm__ volatile(\"mov %0,%%edi; mov $60,%%eax; syscall\" :: \"r\"(s-10)\n\
                            : \"edi\",\"eax\"); }\n",
        FUNCTION_SECTIONS,
    );
    let order = |exe: &Path| function_order(exe, &["fa", "gb", "fc", "gd"]);
    let plain = order(&t.link_ok(&[]));
    let reversed = t.link_ok(&["--shuffle-sections=.text.g*=-1"]);
    assert_eq!(run(&reversed).status.code(), Some(0));
    let want: Vec<String> = plain
        .iter()
        .map(|name| match name.as_str() {
            "gb" => "gd".to_string(),
            "gd" => "gb".to_string(),
            other => other.to_string(),
        })
        .collect();
    assert_eq!(order(&reversed), want);
    // A seed shuffles the matching sections only; the rest keep their place.
    for seed in [1u32, 2, 3, 7] {
        let exe = t.link_ok(&[&format!("--shuffle-sections=.text.g*={seed}")]);
        assert_eq!(run(&exe).status.code(), Some(0), "seed {seed} did not run");
        let got = order(&exe);
        for (at, name) in plain.iter().enumerate() {
            if name.starts_with('f') {
                assert_eq!(&got[at], name, "seed {seed}: {got:?}");
            }
        }
    }
}

/// `--compress-sections=<glob>=<scheme>`: the general form of
/// `--compress-debug-sections`, for any non-allocated section, with the last
/// matching rule winning.
#[test]
fn compress_sections_compresses_what_the_glob_names() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "c.c",
        "void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        &["-g", "-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    // A non-alloc section big enough that compressing it pays.
    let big = format!(
        ".section .mynote,\"\",@progbits\n.ascii \"{}\"\n",
        "A".repeat(4000)
    );
    t.compile("big.s", &big, &[]);

    let raw = section_table(&t.link_ok(&[]));
    let size_of = |secs: &[(String, u64, u64)], name: &str| {
        secs.iter().find(|(n, _, _)| n == name).map(|(_, _, s)| *s)
    };
    assert_eq!(size_of(&raw, ".mynote"), Some(4000));

    let exe = t.link_ok(&["--compress-sections=.mynote=zlib"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let secs = section_table(&exe);
    let compressed = size_of(&secs, ".mynote").unwrap();
    assert!(compressed < 200, "not compressed: {compressed} bytes");
    let sections = readelf_stdout(&["-SW"], &exe);
    let row = sections.lines().find(|l| l.contains(".mynote")).unwrap();
    assert!(row.contains(" C "), "SHF_COMPRESSED is not set: {row}");

    // The last matching rule wins.
    let exe = t.link_ok(&[
        "--compress-debug-sections=zlib",
        "--compress-sections=.debug_info=none",
    ]);
    let secs = section_table(&exe);
    let info = size_of(&secs, ".debug_info").unwrap();
    let raw_info = size_of(&raw, ".debug_info").unwrap();
    assert_eq!(info, raw_info, "the `none` rule did not win");

    // An allocated section is never compressed: the loader reads it as it is.
    let exe = t.link_ok(&["--compress-sections=.text=zlib"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let secs = section_table(&exe);
    assert_eq!(size_of(&secs, ".text"), size_of(&raw, ".text"));
}

/// A script body may assign the location counter a computed address, and a
/// body that only reserves space still makes a section (both as in the
/// kernel's vmlinux.lds).
#[test]
fn script_body_can_move_the_location_counter() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.c",
        "int d = 5;\nvoid _start(void){}\n",
        &["-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = t.path("dot.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n\
         \x20 . = 0x400000;\n\
         \x20 .text : { _stext = .; *(.text*) _etext = .; }\n\
         \x20 text_size = _etext - _stext;\n\
         \x20 .data : { stack_start = .; *(.data*) . = stack_start + 0x1000; stack_end = .; }\n\
         \x20 .lookup : { lookup = .; . += ((text_size / 8) + 1) * 4; lookup_end = .; }\n\
         }\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();
    let exe = t.link_ok(&["-T", &sc, "-e", "_start"]);

    let at = |name: &str| symbol_value(&exe, name).unwrap();
    // The counter moved to the computed address, not just past the content.
    assert_eq!(at("stack_end") - at("stack_start"), 0x1000);
    // A body that only reserves space still produces a section of that size.
    let reserved = ((at("text_size") / 8) + 1) * 4;
    assert_eq!(at("lookup_end") - at("lookup"), reserved);
    let secs = section_table(&exe);
    let lookup = secs
        .iter()
        .find(|(n, _, _)| n == ".lookup")
        .expect("the reservation made no section");
    assert_eq!(lookup.2, reserved);

    // ld agrees, symbol for symbol.
    let gnu = t.path("dot.gnu");
    output_ok(
        Command::new("ld")
            .args(["-T", &sc, "-e", "_start", "-o"])
            .arg(&gnu)
            .args(&t.objects),
        "ld",
    );
    for name in [
        "stack_start",
        "stack_end",
        "lookup",
        "lookup_end",
        "text_size",
    ] {
        assert_eq!(
            symbol_value(&exe, name),
            symbol_value(&gnu, name),
            "{name} differs from ld's"
        );
    }
}

/// A script-defined symbol belongs to the section its value falls in, as in
/// ld, unless `ABSOLUTE()` asks otherwise.
#[test]
fn linker_defined_symbols_belong_to_their_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "s.c",
        "int d = 5;\nvoid _start(void){}\n",
        &[
            "-fno-pic",
            "-fcf-protection=none",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let script = t.path("sym.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n\
         \x20 . = 0x400000;\n\
         \x20 before_text = .;\n\
         \x20 .text : { inside_text = .; *(.text*) end_text = .; }\n\
         \x20 after_text = .;\n\
         \x20 . = ALIGN(4096);\n\
         \x20 .data : { inside_data = .; *(.data*) }\n\
         \x20 after_data = .;\n\
         \x20 abs_sym = ABSOLUTE(0x1234);\n\
         }\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();
    let exe = t.link_ok(&["-T", &sc, "-e", "_start"]);
    let gnu = t.path("sym.gnu");
    output_ok(
        Command::new("ld")
            .args(["-T", &sc, "-e", "_start", "-o"])
            .arg(&gnu)
            .args(&t.objects),
        "ld",
    );

    // `nm`'s letter is the section class: T text, D data, A absolute.
    let classes = |exe: &Path| -> Vec<String> {
        let out = Command::new("nm").arg(exe).output().unwrap();
        let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| {
                [
                    "before_text",
                    "inside_text",
                    "end_text",
                    "after_text",
                    "inside_data",
                    "after_data",
                    "abs_sym",
                ]
                .iter()
                .any(|n| l.ends_with(n))
            })
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                format!("{} {}", f[f.len() - 2], f[f.len() - 1])
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        classes(&exe),
        classes(&gnu),
        "symbol sections differ from ld's"
    );
    assert!(
        classes(&exe).iter().any(|s| s == "A abs_sym"),
        "{:?}",
        classes(&exe)
    );
}

/// Padding between functions is no-ops, not zeroes, so a disassembler such
/// as objtool stays in sync.
#[test]
fn code_padding_is_nops() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "p.c",
        "__attribute__((aligned(64))) int one(void){return 1;}\n\
         __attribute__((aligned(64))) int two(void){return 2;}\n\
         void _start(void){ one(); two(); }\n",
        FUNCTION_SECTIONS,
    );
    let exe = t.link_ok(&["-e", "_start"]);
    let out = Command::new("objdump")
        .args(["-d"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("nop"), "no padding no-ops in:\n{text}");
    // A zero pair decodes as `add %al,(%rax)`.
    assert!(
        !text.contains("add    %al,(%rax)"),
        "zero padding left in an executable section:\n{text}"
    );

    // The same between merged `.text` sections of a relocatable output.
    let mut t2 = TestDir::new();
    for (name, body) in [
        ("a.c", "int a(void){return 1;}"),
        ("b.c", "int b(void){return 2;}"),
    ] {
        t2.compile(
            name,
            &format!("__attribute__((aligned(64))) {body}\n"),
            &["-O1", "-fno-pic", "-fno-asynchronous-unwind-tables"],
        );
    }
    let obj = t2.path("rel.o");
    bald_relocatable(&obj, &t2.objects);
    let out = Command::new("objdump")
        .args(["-d"])
        .arg(&obj)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("nop"),
        "no padding no-ops in the -r output:\n{text}"
    );
}

#[test]
fn mllvm_options_do_not_change_non_lto_elf_links() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "start.s",
        ".text\n.globl _start\n_start:\n xor %edi,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let output = t.path("out");
    let link = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(&output)
            .arg(&object)
            .args(options)
            .output()
            .unwrap()
    };
    assert!(link(&[]).status.success());
    let baseline = std::fs::read(&output).unwrap();
    for options in [
        vec!["-mllvm", "-enable-machine-outliner=never"],
        vec!["--mllvm", "-enable-machine-outliner=never"],
        vec!["-mllvm=-enable-machine-outliner=never"],
        vec!["--mllvm=-enable-machine-outliner=never"],
        vec!["--lto-O0"],
    ] {
        let result = link(&options);
        assert!(
            result.status.success(),
            "{options:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(std::fs::read(&output).unwrap(), baseline);
        assert_eq!(run(&output).status.code(), Some(0));
    }
    let result = link(&["--lto-adapter=missing-adapter"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--lto-adapter"));
}

fn nm_address(exe: &Path, name: &str) -> u64 {
    let output = Command::new("nm").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.ends_with(&format!(" {name}")))
        .unwrap_or_else(|| panic!("{name} missing:\n{text}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// getopt accepts `--name=value` for every value-taking long option, and ld,
/// lld and mold with it; so does bald.
#[test]
fn joined_values_work_for_every_value_option() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        "void _start(void) { __asm__ volatile(\"mov $60,%eax; mov $4,%edi; syscall\"); }",
        &["-ffreestanding", "-fno-pic"],
    );
    let map = t.path("out.map");
    let output = t.path("renamed");
    let exe = t.link_ok(&[
        "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
        &format!("--Map={}", map.display()),
        &format!("--output={}", output.display()),
        "--library-path=.",
        "--init=_start",
    ]);
    assert!(!exe.exists() || exe != output);
    assert!(map.exists());
    assert_eq!(run(&output).status.code(), Some(4));
}

#[test]
fn diagnostics_demangle_unless_asked_not_to() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.cc",
        "namespace ns { int f(int); } int main() { return ns::f(1); }",
        &[],
    );
    let (_, output) = t.link(&[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("ns::f(int)"), "{error}");
    for flag in ["--no-demangle", "--demangle=none"] {
        let (_, output) = t.link(&[flag]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("_ZN2ns1fEi"), "{flag}: {error}");
    }
}

#[test]
fn warn_common_and_sort_common_follow_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        "char c1; long long big __attribute__((aligned(32))); char c2;\n\
         void _start(void) { __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }",
        &["-fcommon", "-ffreestanding", "-fno-pic"],
    );
    t.compile("b.c", "char c1; int ov;", &["-fcommon"]);
    t.compile("c.c", "int ov = 3;", &[]);
    let (_, output) = t.link(&["--warn-common"]);
    assert!(output.status.success());
    let warnings = String::from_utf8_lossy(&output.stderr);
    assert!(warnings.contains("multiple common of `c1'"), "{warnings}");
    assert!(
        warnings.contains("common of `ov' overridden by definition"),
        "{warnings}"
    );
    let exe = t.link_ok(&["--sort-common"]);
    assert!(nm_address(&exe, "big") < nm_address(&exe, "c1"));
    let exe = t.link_ok(&["--sort-common=ascending"]);
    assert!(nm_address(&exe, "c1") < nm_address(&exe, "big"));
    assert!(nm_address(&exe, "c2") < nm_address(&exe, "big"));
}

#[test]
fn map_files_open_with_archive_members_like_gnu_ld() {
    if !elf_x86_64_host() {
        return;
    }
    // GNU ld's map opens by naming each extracted archive member and the
    // reference that pulled it in, and a relocatable link writes one too.
    // glibc's build reads exactly that from a `-r` link to learn which
    // members its dynamic loader needs.
    let t = TestDir::new();
    let main = t.path("main.o");
    let member = t.path("fn.o");
    std::fs::write(
        t.path("main.c"),
        "int f(void);\nint g(void) { return f(); }\n",
    )
    .unwrap();
    std::fs::write(t.path("fn.c"), "int f(void) { return 0; }\n").unwrap();
    for (source, object) in [("main.c", &main), ("fn.c", &member)] {
        output_ok(
            Command::new("cc")
                .arg("-c")
                .arg(t.path(source))
                .arg("-o")
                .arg(object),
            "cc",
        );
    }
    let archive = t.path("libfn.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&member),
        "ar",
    );
    let map = t.path("out.map");
    output_ok(
        Command::new(bald_test_support_base::bald_executable())
            .arg("-r")
            .arg("-o")
            .arg(t.path("out.o"))
            .arg(&main)
            .arg(&archive)
            .arg(format!("-Map={}", map.display())),
        "bald -r -Map",
    );
    let text = std::fs::read_to_string(&map).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "Archive member included to satisfy reference by file (symbol)"
    );
    // A long member name goes on a line of its own, its reference indented
    // to column 30 on the next.
    let member_name = format!("{}(fn.o)", archive.display());
    let at = lines
        .iter()
        .position(|l| *l == member_name)
        .expect("member line");
    assert_eq!(lines[at + 1], format!("{:30}{} (f)", "", main.display()));
}

/// `-N`/`-n` with shared libraries: as in GNU ld and lld they imply
/// -Bstatic for the inputs after them, and an image linked against a
/// library named before them gets no PT_GNU_RELRO, whose mprotect would take
/// execute permission from the single RWX segment's code.
#[test]
fn omagic_links_no_relro_and_searches_only_archives() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interp = Path::new("/lib64/ld-linux-x86-64.so.2");
    if !interp.exists() {
        eprintln!("skipping: no x86-64 glibc loader");
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj("v.s", ".text\n.globl val\nval: mov $7, %eax\nret\n", &[]);
    let so = t.path("libv.so");
    assert_success(
        &Command::new(bald_test_support_base::bald_executable())
            .args(["-shared", "-o"])
            .arg(&so)
            .arg(&lib)
            .output()
            .unwrap(),
    );
    t.compile(
        "m.s",
        ".globl _start\n.text\n_start: call val@PLT\nmov %eax, %edi\nmov $60, %eax\nsyscall\n",
        &[],
    );
    let dir = t.path("");
    let lib_dir = format!("-L{}", dir.display());
    let (_, searched) = t.link(&["-N", &lib_dir, "-lv"]);
    let stderr = String::from_utf8_lossy(&searched.stderr);
    assert!(
        !searched.status.success() && stderr.contains("cannot find -lv"),
        "{stderr}"
    );
    for flag in ["-N", "-n"] {
        // Named after it, the library is refused as under -Bstatic.
        let (_, refused) = t.link(&[flag, so.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success() && stderr.contains("attempted static link"),
            "{flag}: {stderr}"
        );
        let exe = t.link_ok(&[
            "-dynamic-linker",
            interp.to_str().unwrap(),
            so.to_str().unwrap(),
            flag,
        ]);
        let headers = readelf_stdout(&["-lW"], &exe);
        assert!(!headers.contains("GNU_RELRO"), "{flag}:\n{headers}");
        let status = Command::new(&exe)
            .env("LD_LIBRARY_PATH", &dir)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(7), "{flag}: the program did not run");
    }
}

fn function_order(exe: &Path, names: &[&str]) -> Vec<String> {
    let mut functions: Vec<_> = names
        .iter()
        .map(|name| (symbol_value(exe, name).unwrap(), name.to_string()))
        .collect();
    functions.sort();
    functions.into_iter().map(|(_, name)| name).collect()
}

/// The PT_GNU_RELRO range covers one contiguous run inside one LOAD: a RELRO
/// section `--section-start` moves elsewhere is left out rather than
/// stretching the range over the unmapped gap, which ld.so cannot protect.
#[test]
fn relro_range_stops_at_a_relro_section_placed_apart() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "r.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .init_array,\"aw\",@init_array\n.quad _start\n\
         .section .fini_array,\"aw\",@fini_array\n.quad _start\n\
         .data\n.quad 1\n",
        &[],
    );
    let exe = t.link_ok(&[
        "-z",
        "relro",
        "-z",
        "now",
        "--section-start=.fini_array=0x600000",
    ]);
    let headers = readelf_stdout(&["-lW"], &exe);
    let relro = headers
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
            if f.first() != Some(&"GNU_RELRO") {
                return None;
            }
            Some((hex(f[2])?, hex(f[5])?))
        })
        .expect("no PT_GNU_RELRO");
    assert!(
        load_segments(&exe)
            .iter()
            .any(|&(vaddr, _, _, memsz)| vaddr <= relro.0 && relro.0 + relro.1 <= vaddr + memsz),
        "PT_GNU_RELRO {relro:x?} outside every LOAD:\n{headers}"
    );
}

/// `--section-start=.tbss=` far from `.tdata` would stretch PT_TLS over the
/// sections between; GNU ld refuses it as "TLS sections are not adjacent".
#[test]
fn tls_sections_placed_apart_are_refused() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "t.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .tdata,\"awT\",@progbits\n.quad 1\n\
         .section .tbss,\"awT\",@nobits\n.p2align 6\n.zero 16\n\
         .data\n.quad 1\n",
        &[],
    );
    // An aligned `.tbss` alone is fine.
    t.link_ok(&[]);
    let (_, out) = t.link(&["--section-start=.tbss=0x600000"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("TLS sections are not adjacent"),
        "{stderr}"
    );
}

/// `etext`, `_edata` and `_end` mark positions in the section order, as in
/// GNU ld's default script, not address maxima: `-Ttext` below the base and
/// an "awx" section among the data must not move them.
#[test]
fn end_symbols_follow_section_order() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "e.s",
        ".text\n.globl _start\n_start: ret\n\
         .data\n.quad etext, _edata, _end\n\
         .section .wx,\"awx\",@progbits\n.quad 2\n\
         .bss\n.zero 16\n",
        &[],
    );
    for args in [&[][..], &["-Ttext=0x100000"], &["-Tdata=0x300000"]] {
        let exe = t.link_ok(args);
        let secs = section_table(&exe);
        let end = |name: &str| {
            let &(_, addr, size) = secs.iter().find(|(n, _, _)| n == name).unwrap();
            addr + size
        };
        let at = |name: &str| symbol_value(&exe, name).unwrap();
        assert_eq!(at("etext"), end(".text"), "{args:?}");
        assert_eq!(at("_edata"), end(".wx").max(end(".data")), "{args:?}");
        assert_eq!(at("_end"), end(".bss"), "{args:?}");
    }
}

/// A replacing SECTIONS script leaves the standard bounds to its own
/// assignments, as GNU ld and lld do; an INSERT script keeps them.
#[test]
fn replacing_script_leaves_standard_bounds_undefined() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let names = [
        "__bss_start",
        "_edata",
        "edata",
        "etext",
        "_etext",
        "__etext",
        "_end",
        "end",
    ];
    let refs: String = names
        .iter()
        .map(|n| format!(".weak {n}\n.quad {n}\n"))
        .collect();
    t.compile(
        "n.s",
        &format!(".text\n.globl _start\n_start: ret\n.data\n{refs}.bss\n.zero 8\n"),
        &[],
    );
    let replacing = t.path("nl.ld");
    std::fs::write(
        &replacing,
        "SECTIONS { . = 0x10000; .text : { *(.text) } . = 0x20000; \
         .data : { *(.data) } .bss : { *(.bss) } }\n",
    )
    .unwrap();
    let insert = t.path("ins.ld");
    std::fs::write(
        &insert,
        "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    let exe = t.link_ok(&["-T", replacing.to_str().unwrap()]);
    for name in names {
        assert_eq!(
            symbol_value(&exe, name),
            Some(0),
            "{name} defined under a replacing script"
        );
    }
    let exe = t.link_ok(&["-T", insert.to_str().unwrap()]);
    for name in names {
        assert_ne!(
            symbol_value(&exe, name),
            Some(0),
            "{name} undefined under INSERT"
        );
    }
}

/// With a replacing script, no `ENTRY` and no `-e`, GNU ld starts at the
/// target's `start` symbol, then `.text`; `_start` is the default script's.
#[test]
fn replacing_script_without_entry_starts_at_start() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let entry = |exe: &Path| {
        let header = readelf_stdout(&["-hW"], exe);
        let line = header.lines().find(|l| l.contains("Entry point")).unwrap();
        u64::from_str_radix(line.rsplit("0x").next().unwrap().trim(), 16).unwrap()
    };
    for (source, want) in [
        (
            "nop\n.globl _start\n_start: ret\n.globl start\nstart: ret\n",
            0x10002,
        ),
        ("nop\n.globl _start\n_start: ret\n", 0x10000),
    ] {
        let mut t = TestDir::new();
        t.compile("s.s", &format!(".text\n{source}"), &[]);
        let script = t.path("e.ld");
        std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text) } }\n").unwrap();
        let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
        assert_eq!(entry(&exe), want, "{source}");
    }
}

#[test]
fn backlog_entry_and_debug_output_personalities() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("s.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for (entry, want) in [
        ("0b101", 5),
        ("0B101", 5),
        ("+5", 5),
        ("-5", u64::MAX - 4),
        (" 5", 5),
    ] {
        let exe = t.link_ok(&["-e", entry]);
        let bytes = std::fs::read(exe).unwrap();
        assert_eq!(u64::from_le_bytes(bytes[24..32].try_into().unwrap()), want);
    }
    let driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &driver).unwrap();
    let link = |flags: &[&str]| {
        let out = t.path("lld.out");
        output_ok(
            Command::new(&driver)
                .arg("-o")
                .arg(&out)
                .args(flags)
                .arg(t.path("s.o")),
            "lld link",
        );
        std::fs::read(out).unwrap()
    };
    for format in [vec!["-z", "nosectionheader"], vec!["--oformat", "binary"]] {
        let baseline = link(&format);
        for option in ["--debug-names", "--gdb-index"] {
            let mut flags = format.clone();
            flags.push(option);
            assert_eq!(link(&flags), baseline, "{flags:?}");
        }
    }
}

#[test]
fn mixed_large_and_ordinary_common_use_bss_in_both_orders() {
    if !elf_x86_64_host() {
        return;
    }
    for reverse in [false, true] {
        let mut t = TestDir::new();
        let sources = if reverse {
            [".comm mixed,32,16\n", ".largecomm mixed,64,32\n"]
        } else {
            [".largecomm mixed,64,32\n", ".comm mixed,32,16\n"]
        };
        t.compile("a.s", sources[0], &[]);
        t.compile("b.s", sources[1], &[]);
        t.compile("s.s", ".text\n.globl _start\n_start: ret\n", &[]);
        let exe = t.link_ok(&[]);
        assert!(!section_names(&exe).iter().any(|name| name == ".lbss"));
        let partial = t.link_ok(&["-r"]);
        let symbols = readelf_stdout(&["-sW"], &partial);
        let mixed = symbols
            .lines()
            .find(|line| line.ends_with(" mixed"))
            .unwrap();
        assert!(mixed.contains("COM"), "{mixed}");
    }
}

#[test]
fn lld_noinhibit_downgrades_executable_stack_with_counted_warning() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "s.s",
        ".text\n.globl _start\n_start: ret\n.section .note.GNU-stack,\"x\",@progbits\n",
        &[],
    );
    let driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &driver).unwrap();
    for (flags, success) in [
        (vec![], false),
        (vec!["--noinhibit-exec"], true),
        (vec!["--noinhibit-exec", "--fatal-warnings"], false),
    ] {
        let out = Command::new(&driver)
            .arg("-o")
            .arg(t.path("out"))
            .args(flags)
            .arg(t.path("s.o"))
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("requires an executable stack"));
    }
}
