#![cfg(not(windows))]

//! ELF end-to-end tests: options.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_elf::elf_metadata::*;
use bald_test_support_elf::elf_script::*;
use std::{path::Path, process::Command};

#[test]
fn cli_errors_expose_stable_categories() {
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("--no-fork")
            .args(args)
            .output()
            .unwrap()
    };
    let category = |output: &std::process::Output, expected: &str| {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("error[{expected}]")),
            "wrong error category in: {stderr}"
        );
    };

    category(
        &run(&[std::ffi::OsStr::new("--definitely-not-a-bald-option")]),
        "invalid-invocation",
    );

    let t = TestDir::new();
    let missing = t.path("missing.o");
    let output = t.path("out");
    category(
        &run(&[
            missing.as_os_str(),
            std::ffi::OsStr::new("-o"),
            output.as_os_str(),
        ]),
        "environment",
    );

    let missing_version = t.path("missing.version");
    category(
        &run(&[
            std::ffi::OsStr::new("--version-script"),
            missing_version.as_os_str(),
        ]),
        "environment",
    );

    let script = t.path("script.ld");
    std::fs::write(&script, "INCLUDE missing.inc\n").unwrap();
    category(
        &run(&[std::ffi::OsStr::new("-T"), script.as_os_str()]),
        "environment",
    );

    category(
        &run(&[
            std::ffi::OsStr::new("--pdb=side.pdb"),
            missing.as_os_str(),
            std::ffi::OsStr::new("-o"),
            output.as_os_str(),
        ]),
        "unsupported-feature",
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
        &run(&[
            malformed.as_os_str(),
            std::ffi::OsStr::new("-o"),
            output.as_os_str(),
        ]),
        "malformed-input",
    );

    let malformed_script = t.path("malformed-script.ld");
    std::fs::write(&malformed_script, "GROUP(a.o AS_NEEDED(libx.so)").unwrap();
    let malformed_script_error = run(&[
        malformed_script.as_os_str(),
        std::ffi::OsStr::new("-o"),
        output.as_os_str(),
    ]);
    category(&malformed_script_error, "malformed-input");
    let stderr = String::from_utf8_lossy(&malformed_script_error.stderr);
    assert!(
        stderr.contains("invalid linker script") && stderr.contains("expected"),
        "linker-script diagnostic was lost: {stderr}"
    );

    let unsupported_script = t.path("unsupported-script.ld");
    std::fs::write(&unsupported_script, "INCLUDE child.ld").unwrap();
    let unsupported_script_error = run(&[
        unsupported_script.as_os_str(),
        std::ffi::OsStr::new("-o"),
        output.as_os_str(),
    ]);
    category(&unsupported_script_error, "unsupported-feature");

    let malformed_version = t.path("malformed.version");
    std::fs::write(&malformed_version, "VERSION { global:").unwrap();
    category(
        &run(&[
            std::ffi::OsStr::new("--version-script"),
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .args([
            "-Wl,--audit=libaudit.so",
            "-Wl,--depaudit=libdepaudit.so",
            "-Wl,--filter=libreal.so",
            "-Wl,--auxiliary=libaux.so",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = Command::new(readelf())
        .args(["-dW"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&d.stdout);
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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires executable stack"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("RWX permissions"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, out) = t2.link(&["-T", &sc, "-w"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).is_empty(),
        "-w must silence it: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, out) = t2.link(&["-T", &sc, "--error-rwx-segments"]);
    assert!(
        !out.status.success(),
        "--error-rwx-segments must fail the link"
    );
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
        let hdrs = Command::new(readelf())
            .args(["-lW"])
            .arg(&exe)
            .output()
            .unwrap();
        let load = String::from_utf8_lossy(&hdrs.stdout)
            .lines()
            .find(|l| l.trim_start().starts_with("LOAD"))
            .unwrap()
            .to_string();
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
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .current_dir(t.dir.path())
        .args(["--no-fork", "-e", "_start", "-o"])
        .arg(&exe)
        .args(["--", "-weird.o"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let t2 = TestDir::new();
    let src = t2.path("g.c");
    std::fs::write(&src, "int gfn(void){return 1;}\n").unwrap();
    let so = t2.path("g.so");
    let bdir = bald_as_ld(&t2);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .arg("-Wl,-Bgroup")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = Command::new(readelf())
        .args(["-dW"])
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("GROUP"),
        "-Bgroup did not reach DT_FLAGS_1:\n{}",
        String::from_utf8_lossy(&d.stdout)
    );
}

/// The lld-side flags: `--print-icf-sections` says what folded,
/// `--keep-unique` keeps a section out of it, `--no-rosegment` drops the
/// read-only segment, and `--spare-program-headers` leaves room in the
/// table.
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
        &[
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let (exe, out) = t.link(&["--icf=all", "--print-icf-sections"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(report.contains("selected section"), "{report}");
    assert!(
        report.contains(".text.twin_a") && report.contains(".text.twin_b"),
        "the twins did not fold:\n{report}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // --keep-unique holds one of them back.
    let (_, out) = t.link(&["--icf=all", "--print-icf-sections", "--keep-unique=twin_b"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("twin_b"),
        "--keep-unique did not keep it: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Segment shaping.
    let plain = load_segments(&t.link_ok(&[]));
    let merged = load_segments(&t.link_ok(&["--no-rosegment"]));
    assert!(
        merged.len() < plain.len(),
        "--no-rosegment did not merge anything: {plain:x?} -> {merged:x?}"
    );
    let exe = t.link_ok(&["--spare-program-headers=3"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let hdrs = Command::new(readelf())
        .args(["-lW"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&hdrs.stdout);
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

/// SHF_LINK_ORDER: the table that describes the functions must be in the
/// order the functions ended up in — the contract
/// `-fpatchable-function-entry` relies on, and the flag and `sh_link` say so
/// in the output.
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
        &[
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    // The compiler has to have produced the thing under test.
    let secs = Command::new(readelf())
        .args(["-SW"])
        .arg(&obj)
        .output()
        .unwrap();
    if !String::from_utf8_lossy(&secs.stdout).contains("__patchable_function_entries") {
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
        let out = Command::new(readelf())
            .args(["-SW"])
            .arg(&exe)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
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

/// Two things an object can say about a section that bald used to ignore:
/// SHF_EXCLUDE ("not in the final link") and `.gnu.warning.SYM` ("tell
/// whoever references SYM this").
#[test]
fn excluded_sections_are_dropped_and_warnings_delivered() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "lib.s",
        ".section .excluded,\"e\",@progbits\n\
         .quad 0xdeadbeef\n\
         .section .gnu.warning.oldfunc,\"\",@progbits\n\
         .ascii \"oldfunc is deprecated\"\n\
         .text\n.globl oldfunc\noldfunc: ret\n",
        &[],
    );
    let lib = t.objects[0].clone();
    t.objects.clear();
    t.compile(
        "use.s",
        ".globl _start\n_start:\n call oldfunc\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );
    let user = t.objects[0].clone();

    let (exe, out) = t.link(&[lib.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
    // The message reaches whoever referenced the symbol...
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("oldfunc is deprecated"),
        "the warning was not delivered: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // ...and neither section is in the image.
    let names: Vec<String> = section_table(&exe).into_iter().map(|(n, _, _)| n).collect();
    assert!(!names.iter().any(|n| n == ".excluded"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with(".gnu.warning")),
        "{names:?}"
    );

    // A link that does not reference the symbol hears nothing.
    let mut t2 = TestDir::new();
    t2.compile("q.s", ".globl _start\n_start:\n ret\n", &[]);
    let (_, out) = t2.link(&[lib.to_str().unwrap()]);
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("deprecated"),
        "warned about a symbol nobody referenced: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A relocatable output keeps both: it is an input to a later link, and
    // that link is the one that has to see them.
    let obj = t.path("rel.o");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-r", "-o"])
        .arg(&obj)
        .arg(&lib)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let names: Vec<String> = section_table(&obj).into_iter().map(|(n, _, _)| n).collect();
    assert!(names.iter().any(|n| n == ".excluded"), "{names:?}");
    assert!(
        names.iter().any(|n| n == ".gnu.warning.oldfunc"),
        "{names:?}"
    );
    let _ = user;
}

/// `.gnu.linkonce.*`: COMDAT before section groups. The first section of a
/// name wins and the rest are discarded — without that, a second copy of an
/// inline definition is a duplicate-symbol error rather than a link.
#[test]
fn gnu_linkonce_sections_deduplicate_by_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Two objects with the same linkonce section and the same symbol in it,
    // returning different values, so which copy survived is visible.
    for (name, value) in [("one.s", 11), ("two.s", 22)] {
        t.compile(
            name,
            &format!(
                ".section .gnu.linkonce.t.dup,\"ax\",@progbits\n\
                 .globl dup_fn\ndup_fn: mov ${value}, %eax\n ret\n"
            ),
            &[],
        );
    }
    let (one, two) = (t.objects[0].clone(), t.objects[1].clone());
    t.objects.clear();
    t.compile(
        "main.s",
        ".globl _start\n_start:\n call dup_fn\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let exe = t.link_ok(&[one.to_str().unwrap(), two.to_str().unwrap()]);
    // The first copy is the one that survives, as with a COMDAT group.
    assert_eq!(run(&exe).status.code(), Some(11));
    // And it lands in .text, not in a section of its own — ld's default
    // script collects `.gnu.linkonce.t.*` there.
    let secs = section_table(&exe);
    assert!(
        !secs.iter().any(|(n, _, _)| n.starts_with(".gnu.linkonce")),
        "{secs:?}"
    );
}

/// A legacy `.ctors` constructor has to run. The C runtime only walks
/// `.init_array`, so a linker that leaves `.ctors` standing on its own
/// produces a program whose constructor is silently never called — ld folds
/// it in, and so must this.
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&r.stdout),
        "legacy ran\nmain\n",
        "the .ctors entry did not run"
    );
    // Folded into .init_array, and the section is typed and sized as the
    // table of pointers it is.
    let secs = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&secs.stdout);
    assert!(!text.contains(".ctors"), "{text}");
    let row = text
        .lines()
        .find(|l| l.contains(".init_array"))
        .expect("no .init_array");
    assert!(row.contains("INIT_ARRAY"), "{row}");
}

/// `--symbol-ordering-file`: the sections defining the listed symbols go
/// first, in that order — the layout control a profile-driven build uses to
/// put the hot code together.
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
        &[
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not_a_symbol"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, out) = t.link(&[&format!("--symbol-ordering-file={}", list.display())]);
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("not_a_symbol"),
        "silent unless asked: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--start-lib`/`--end-lib`: objects that join the link only if they
/// resolve something, the way archive members do. rustc's lld invocations
/// bracket rlib objects this way, so a build using them must not pull in
/// every object.
#[test]
fn start_lib_objects_are_taken_only_when_needed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let used = t.compile("used.c", "int helper(void){ return 5; }\n", &["-fno-pic"]);
    let unused = t.compile(
        "unused.c",
        "int never_called(void){ return 6; }\nint unused_global = 42;\n",
        &["-fno-pic"],
    );
    t.objects.clear();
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

    // --whole-archive outranks it: then everything comes in.
    let exe = t.link_ok(&[
        "--whole-archive",
        "--start-lib",
        used.to_str().unwrap(),
        unused.to_str().unwrap(),
        "--end-lib",
        "--no-whole-archive",
    ]);
    let names = static_symbol_names(&exe);
    assert!(names.iter().any(|n| n == "never_called"), "{names:?}");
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

    // The bare form splits the same sections here — `.mine` is an orphan,
    // one no script names — and is checked against ld's own definition of
    // that word in `unique_splits_orphan_sections_and_nothing_else`.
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

    let kept: Vec<String> = section_table(&t.link_ok(&["-T", &sc]))
        .into_iter()
        .map(|(n, _, _)| n)
        .collect();
    assert!(kept.iter().any(|n| n == ".junk"), "{kept:?}");
    assert!(kept.iter().any(|n| n.starts_with(".debug")), "{kept:?}");

    let exe = t.link_ok(&["-T", &sc, "--orphan-handling=discard"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let left: Vec<String> = section_table(&exe).into_iter().map(|(n, _, _)| n).collect();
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

    // Without a SECTIONS script bald has no orphans — its own layout names
    // everything it makes — and it says so rather than doing nothing.
    let (_, out) = t.link(&["-e", "_start", "--orphan-handling=discard"]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("nothing to act on"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--reverse-sections` and `--shuffle-sections[=SEED]` disturb the order of
/// input sections — and the program still runs, which is the point: what
/// they find is code that depended on an order nothing promised, not a
/// linker that broke the image.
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
        &[
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let order = |exe: &Path| -> Vec<String> {
        let mut fns: Vec<(u64, String)> = ["fa", "fb", "fc", "fd"]
            .iter()
            .map(|n| (symbol_value(exe, n).unwrap(), n.to_string()))
            .collect();
        fns.sort();
        fns.into_iter().map(|(_, n)| n).collect()
    };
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
    // ...and the seed is what varies the order. Four functions have only 24
    // arrangements, so two particular seeds may agree by chance; several
    // seeds all agreeing would mean the seed does nothing.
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
    // A reader gets the standard SHF_COMPRESSED form: Elf64_Chdr, then the
    // stream, and the header says what it holds.
    let out = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    let row = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.contains(".mynote"))
        .unwrap()
        .to_string();
    assert!(row.contains(" C "), "SHF_COMPRESSED is not set: {row}");

    // The last rule wins, which is how a build compresses everything but one
    // section.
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

/// A script body may move the location counter to an address it computes,
/// and a description whose body only does that still makes a section. Both
/// come from the kernel: `.text` aligns a thunk to a 2 MB alias with
/// `. = untrain | (1 << 21)`, and `.orc_lookup` is nothing but
/// `{ orc_lookup = .; . += <expr>; orc_lookup_end = .; }`.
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
    let out = Command::new("ld")
        .args(["-T", &sc, "-e", "_start", "-o"])
        .arg(&gnu)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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

/// A symbol the linker defines belongs to the section its value falls in,
/// as ld's does — `_text` is a `T`, `__bss_stop` a `B`. The kernel's
/// kallsyms rejects an image where a symbol inside `.text` claims to be
/// absolute, and `ABSOLUTE()` is how a script asks for one that is.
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
    let out = Command::new("ld")
        .args(["-T", &sc, "-e", "_start", "-o"])
        .arg(&gnu)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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

/// Padding between functions is no-ops, not zeroes: a reader that decodes
/// the section — objtool on the kernel's `vmlinux.o` — desynchronises on a
/// run of zeroes and then cannot find the next function.
#[test]
fn code_padding_is_nops() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Two functions with a 64-byte alignment requirement: the gap between
    // them is padding the linker writes.
    t.compile(
        "p.c",
        "__attribute__((aligned(64))) int one(void){return 1;}\n\
         __attribute__((aligned(64))) int two(void){return 2;}\n\
         void _start(void){ one(); two(); }\n",
        &[
            "-O1",
            "-ffunction-sections",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let exe = t.link_ok(&["-e", "_start"]);
    let out = Command::new("objdump")
        .args(["-d"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("nop"), "no padding no-ops in:\n{text}");
    // And nothing decodes as the `add %al,(%rax)` a zero pair would.
    assert!(
        !text.contains("add    %al,(%rax)"),
        "zero padding left in an executable section:\n{text}"
    );

    // The same in a relocatable output, which is what objtool reads. Two
    // objects' `.text` merge there, and the second one's alignment is the
    // gap.
    let mut t2 = TestDir::new();
    for (name, body) in [
        ("a.c", "int a(void){return 1;}"),
        ("b.c", "int b(void){return 2;}"),
    ] {
        t2.compile(
            name,
            &format!(
                "__attribute__((aligned(64))) {body}
"
            ),
            &["-O1", "-fno-pic", "-fno-asynchronous-unwind-tables"],
        );
    }
    let obj = t2.path("rel.o");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-r", "-o"])
        .arg(&obj)
        .args(&t2.objects)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
