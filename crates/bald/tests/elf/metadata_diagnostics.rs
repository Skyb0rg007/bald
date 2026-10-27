#![cfg(not(windows))]

//! ELF end-to-end tests: metadata diagnostics.

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_libc::{GLIBC_DIR, gcc_dir};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_elf::elf_fixtures::PLAIN;
use bald_test_support_elf::elf_harness::{assert_success, driver, write_file, x86_64_host};
use bald_test_support_elf::elf_metadata::static_symbol_names;
use bald_test_support_elf::elf_script::{section_table, symbol_value, system_ld};
use bald_test_support_lld::{Flavor, reference_lld};
use std::{
    path::Path,
    process::{Command, Output},
};

/// gcc linking with bald (`bald`) or with its default, the system ld.
fn gcc(t: &TestDir, bald: bool) -> Command {
    if bald {
        driver(t, "gcc")
    } else {
        Command::new("gcc")
    }
}

#[track_caller]
fn assert_stderr_has(out: &Output, needle: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(needle), "{stderr}");
}

/// `--package-metadata` writes the note a distribution's crash handler reads,
/// byte for byte as ld writes it, and warns/ignores malformed GNU payloads.
#[test]
fn package_metadata_note_matches_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let t = TestDir::new();
    let src = write_file(&t, "p.c", "int main(void){return 0;}\n");
    let json = r#"{"type":"deb","name":"bald","version":"1.0-1"}"#;
    let mut built = Vec::new();
    for (tag, bald) in [("bald", true), ("gnu", false)] {
        let exe = t.path(&format!("p-{tag}.out"));
        let out = gcc(&t, bald)
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg("-Xlinker")
            .arg(format!("--package-metadata={json}"))
            .output()
            .unwrap();
        assert_success(&out);
        // The note's bytes, without the address column where the two images
        // legitimately differ.
        let body: String = readelf_stdout(&["-x", ".note.package"], &exe)
            .lines()
            .filter(|l| l.trim_start().starts_with("0x"))
            .map(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
            .collect();
        assert!(!body.is_empty(), "{tag}: no .note.package");
        built.push(body);
        assert_eq!(
            run(&exe).status.code(),
            Some(0),
            "{tag}: linked program broke"
        );
    }
    assert_eq!(built[0], built[1], "the note differs from ld's");

    // GNU warns and ignores malformed metadata; fatal warnings reject it.
    let mut t2 = TestDir::new();
    t2.compile("q.c", "int main(void){return 0;}\n", &[]);
    let (_, out) = t2.link(&["--package-metadata={\"type\":"]);
    assert_success(&out);
    assert_stderr_has(&out, "not valid JSON");
    let (_, fatal) = t2.link(&["--fatal-warnings", "--package-metadata={\"type\":"]);
    assert!(!fatal.status.success());
}

/// `--retain-symbols-file` keeps the listed names and nothing else, matching
/// ld's symbol table exactly.
#[test]
fn retain_symbols_file_trims_the_symbol_table_like_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "r.c",
        "#include <stdio.h>\n\
         static int helper(int x){return x+1;}\n\
         int keep_me = 7;\n\
         int drop_me = 9;\n\
         int main(void){ printf(\"%d\\n\", helper(keep_me)+drop_me); return 0; }\n",
    );
    let list = write_file(&t, "keep.txt", "main\nkeep_me\n");
    let mut names = Vec::new();
    for (tag, bald) in [("bald", true), ("gnu", false)] {
        let exe = t.path(&format!("r-{tag}.out"));
        let out = gcc(&t, bald)
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg("-Xlinker")
            .arg(format!("--retain-symbols-file={}", list.display()))
            .output()
            .unwrap();
        assert_success(&out);
        assert_eq!(run(&exe).status.code(), Some(0));
        let mut got = static_symbol_names(&exe);
        got.sort();
        names.push(got);
    }
    assert!(names[0].iter().any(|n| n == "keep_me"), "{:?}", names[0]);
    assert!(!names[0].iter().any(|n| n == "drop_me"), "{:?}", names[0]);
    assert_eq!(names[0], names[1], "symbol table differs from ld's");
}

/// `-z nosectionheader` writes an image with no section header table — and
/// the program still runs, which is the only thing left to check it with.
#[test]
fn no_section_header_still_produces_a_running_program() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "s.c",
        "#include <stdio.h>\nint main(void){puts(\"headerless\");return 0;}\n",
    );
    let exe = t.path("s.out");
    output_ok(
        driver(&t, "gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .args(["-Wl,-z,nosectionheader"]),
        "gcc/bald",
    );
    let r = run(&exe);
    assert_eq!(String::from_utf8_lossy(&r.stdout), "headerless\n");

    let text = readelf_stdout(&["-hW"], &exe);
    for field in [
        "Start of section headers:          0",
        "Size of section headers:           0",
        "Number of section headers:         0",
        "Section header string table index: 0",
    ] {
        assert!(text.contains(field), "missing `{field}` in:\n{text}");
    }
    // Nothing is left after the last section: the tables a header table
    // would have named are gone with it.
    assert!(section_table(&exe).is_empty());
}

/// An undefined reference: a hard error by default, a warning with
/// `--warn-unresolved-symbols`, fatal again under `--fatal-warnings`, and
/// reported-but-written under `--noinhibit-exec`.
#[test]
fn unresolved_reference_reporting_follows_the_flags() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "u.s",
        ".globl _start\n_start:\n call missing\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );

    let (exe, out) = t.link(&[]);
    assert!(
        !out.status.success(),
        "an undefined symbol must fail the link"
    );
    assert!(!exe.exists(), "a failed link must not leave an output");

    let (exe, out) = t.link(&["--warn-unresolved-symbols"]);
    assert_success(&out);
    assert_stderr_has(&out, "warning: undefined symbol: missing");
    assert!(exe.exists());

    let (exe, out) = t.link(&["--warn-unresolved-symbols", "--fatal-warnings"]);
    assert!(!out.status.success(), "--fatal-warnings must fail the link");
    assert!(!exe.exists(), "--fatal-warnings must not leave an output");

    let (exe, out) = t.link(&["--noinhibit-exec"]);
    assert_success(&out);
    assert_stderr_has(&out, "error: undefined symbol: missing");
    assert!(exe.exists(), "--noinhibit-exec keeps the output");
}

/// A shared library whose own references nobody can satisfy fails an
/// executable link, as it does with ld — and a library that reaches its
/// dependency through DT_NEEDED and a runpath does not.
#[test]
fn shared_library_undefined_references_are_checked() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let dir = t.path("libs");
    std::fs::create_dir_all(&dir).unwrap();

    // liborphan.so references a name that exists nowhere.
    let orphan_src = write_file(
        &t,
        "orphan.c",
        "extern int nowhere(void);\nint libfn(void){return nowhere();}\n",
    );
    let orphan = dir.join("liborphan.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&orphan)
            .arg(&orphan_src)
            .arg("-Wl,--allow-shlib-undefined"),
        "gcc -shared",
    );

    let main_src = write_file(
        &t,
        "m.c",
        "extern int libfn(void);\nint main(void){return libfn();}\n",
    );
    let link = |args: &[&str], name: &str| {
        driver(&t, "gcc")
            .arg("-o")
            .arg(t.path(name))
            .arg(&main_src)
            .arg(format!("-L{}", dir.display()))
            .args(["-lorphan"])
            .args(args)
            .output()
            .unwrap()
    };
    let out = link(&[], "m1.out");
    assert!(
        !out.status.success(),
        "an unsatisfiable library must fail the link"
    );
    assert_stderr_has(&out, "undefined reference to `nowhere'");
    let out = link(&["-Wl,--allow-shlib-undefined"], "m2.out");
    assert_success(&out);
    // An --unresolved-symbols mode that ignores shared libraries waives the
    // check, and --warn-unresolved-symbols makes it a warning (ld and lld).
    for mode in ["ignore-all", "ignore-in-shared-libs"] {
        let out = link(&[&format!("-Wl,--unresolved-symbols={mode}")], "m3.out");
        assert_success(&out);
    }
    let out = link(&["-Wl,--warn-unresolved-symbols"], "m4.out");
    assert_success(&out);
    assert_stderr_has(&out, "undefined reference to `nowhere'");
    // The later of --(no-)allow-shlib-undefined and --unresolved-symbols
    // decides, as in GNU ld.
    let later = |args: &[&str]| link(args, "m5.out").status.success();
    assert!(later(&[
        "-Wl,--unresolved-symbols=report-all",
        "-Wl,--allow-shlib-undefined"
    ]));
    assert!(!later(&[
        "-Wl,--allow-shlib-undefined",
        "-Wl,--unresolved-symbols=ignore-in-object-files"
    ]));
    assert!(!later(&[
        "-Wl,--unresolved-symbols=ignore-all",
        "-Wl,--no-allow-shlib-undefined"
    ]));

    // A library that names its dependency and says where to find it is fine:
    // the check follows DT_NEEDED, with $ORIGIN expanded as the loader does.
    let dep_dir = dir.join("deps");
    std::fs::create_dir_all(&dep_dir).unwrap();
    let a_src = write_file(&t, "a.c", "int fa(void){return 42;}\n");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(dep_dir.join("liba.so"))
            .arg(&a_src),
        "gcc -shared",
    );
    let b_src = write_file(
        &t,
        "b.c",
        "extern int fa(void);\nint fb(void){return fa();}\n",
    );
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(dir.join("libb.so"))
            .arg(&b_src)
            .arg(format!("-L{}", dep_dir.display()))
            .args(["-la", "-Wl,-rpath,$ORIGIN/deps"]),
        "gcc -shared",
    );
    let mb_src = write_file(
        &t,
        "mb.c",
        "extern int fb(void);\nint main(void){return fb()-42;}\n",
    );
    output_ok(
        driver(&t, "gcc")
            .arg("-o")
            .arg(t.path("mb.out"))
            .arg(&mb_src)
            .arg(format!("-L{}", dir.display()))
            .args(["-lb", "-Wl,-rpath,", "-Wl,--no-allow-shlib-undefined"]),
        "a resolvable DT_NEEDED chain",
    );
}

/// `--just-symbols` takes another program's symbols as absolute addresses,
/// without linking a byte of it — and does not displace a name this link
/// defines for itself.
#[test]
fn just_symbols_borrows_another_programs_addresses() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let other_src = write_file(
        &t,
        "other.c",
        "int other_data = 5;\nint other_func(void){return other_data;}\nint main(void){return other_func();}\n",
    );
    let other = t.path("other.out");
    output_ok(
        Command::new("gcc")
            .args(["-no-pie", "-o"])
            .arg(&other)
            .arg(&other_src),
        "gcc",
    );

    let user_src = write_file(
        &t,
        "user.c",
        "#include <stdio.h>\nextern char other_func[];\n\
         int main(void){ printf(\"%p\\n\", (void*)other_func); return 0; }\n",
    );
    let exe = t.path("user.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-no-pie", "-Wl,--gc-sections", "-o"])
            .arg(&exe)
            .arg(&user_src)
            .arg("-Xlinker")
            .arg(format!("--just-symbols={}", other.display())),
        "gcc/bald",
    );
    // The borrowed address is the one the other program gave it...
    let want = symbol_value(&other, "other_func").expect("other_func in the other program");
    let got = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        format!("{want:#x}"),
        "the program printed a different address than the file defines"
    );
    // ...and `main`, defined on both sides, still belongs to this link.
    assert_ne!(
        symbol_value(&exe, "main"),
        symbol_value(&other, "main"),
        "--just-symbols must not displace a definition of this link's own"
    );
}

/// GNU ld reads a `--just-symbols` name as a strong definition: it replaces
/// a weak or common one, and an absolute one beside an object's strong
/// definition of another value is a multiple definition (an equal absolute
/// value is not). A symbol of a section in the file leaves the object's
/// definition in place. Run as ld.lld, the object's definition always wins.
/// The file may be ELF32 or big-endian.
#[test]
fn just_symbols_collide_with_the_links_definitions_as_in_gnu_ld() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj("s.s", ".globl _start\n_start: ret\n", &[]);
    let abs5 = t.obj("abs5.s", ".globl x\n.set x, 5\n", &[]);
    let data = t.obj("data.s", ".data\n.long 0\n.globl x\nx: .long 2\n", &[]);
    let strong = t.obj("strong.s", ".data\n.globl x\nx: .long 1\n", &[]);
    let weak = t.obj("weak.s", ".data\n.weak x\nx: .long 1\n", &[]);
    let common = t.obj("common.s", ".comm x,4\n", &[]);
    let reader = t.obj("reader.s", ".data\n.quad x\n", &[]);
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), &lld).unwrap();
    let link = |object: &Path, symbols: &Path, as_lld: bool| {
        let out = t.path("out");
        let linker = if as_lld {
            lld.clone()
        } else {
            env!("CARGO_BIN_EXE_bald").into()
        };
        let output = Command::new(linker)
            .arg("-o")
            .arg(&out)
            .arg(&start)
            .arg(object)
            .arg("-R")
            .arg(symbols)
            .output()
            .unwrap();
        (output, out)
    };
    let (out, _) = link(&strong, &abs5, false);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("duplicate symbol: x"),
        "{stderr}"
    );
    let (out, exe) = link(&strong, &abs5, true);
    assert_success(&out);
    assert!(symbol_value(&exe, "x").unwrap() > 0x1000);
    for (object, symbols, value) in [
        (&weak, &abs5, Some(5)),
        (&common, &abs5, Some(5)),
        (&abs5, &abs5, Some(5)),
        (&weak, &data, Some(4)),
        (&strong, &data, None),
    ] {
        let (out, exe) = link(object, symbols, false);
        assert_success(&out);
        let x = symbol_value(&exe, "x").unwrap();
        match value {
            Some(value) => assert_eq!(x, value, "{object:?} -R {symbols:?}"),
            None => assert!(x > 0x1000, "{object:?} -R {symbols:?}: {x:#x}"),
        }
    }
    // A big-endian ELF32 file's symbols are read as well.
    let be_src = write_file(&t, "be.s", ".globl x\n.set x, 0x1234\n");
    let be = t.path("be.o");
    let assembled = Command::new("powerpc-linux-gnu-as")
        .arg("-o")
        .arg(&be)
        .arg(&be_src)
        .output();
    if assembled.is_ok_and(|out| out.status.success()) {
        let (out, exe) = link(&reader, &be, false);
        assert_success(&out);
        assert_eq!(symbol_value(&exe, "x"), Some(0x1234));
    }
}

/// lld's `-z dead-reloc-in-nonalloc=GLOB=VALUE` chooses what a matching
/// non-allocated section's reference to a discarded section holds: the
/// last matching rule's value, truncated to a 32-bit field. Without one,
/// 0, or 1 in `.debug_ranges`. The bytes are lld 23's.
#[test]
fn dead_reloc_in_nonalloc_chooses_the_tombstone() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("dr.s", ".globl _start\n.section .text._start,\"ax\"\n_start: ret\n.section .text.dead,\"ax\"\ndead: ret\n.section .debug_info,\"\",@progbits\n.quad dead + 4\n.long dead\n.section .debug_ranges,\"\",@progbits\n.quad dead\n.section .foo,\"\",@progbits\n.quad dead\n", &[]);
    let words = |exe: &Path, section: &str| {
        let dump = readelf_stdout(&["-x", section], exe);
        let line = dump
            .lines()
            .find(|l| l.trim_start().starts_with("0x"))
            .unwrap();
        line.split_whitespace()
            .skip(1)
            .take(3)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let cases: [(&[&str], [&str; 3]); 3] = [
        (
            &[],
            [
                "00000000 00000000 00000000",
                "01000000 00000000 ................",
                "00000000 00000000 ........",
            ],
        ),
        (
            &["-z", "dead-reloc-in-nonalloc=.debug_*=0xffffffffffffffff"],
            [
                "ffffffff ffffffff ffffffff",
                "ffffffff ffffffff ........",
                "00000000 00000000 ........",
            ],
        ),
        (
            &[
                "-z",
                "dead-reloc-in-nonalloc=.debug_*=0xfffffffe",
                "-z",
                "dead-reloc-in-nonalloc=.foo=7",
                "-z",
                "dead-reloc-in-nonalloc=.debug_info=5",
            ],
            [
                "05000000 00000000 05000000",
                "feffffff 00000000 ........",
                "07000000 00000000 ........",
            ],
        ),
    ];
    for (args, want) in cases {
        let exe = t.link_ok(&[&["--gc-sections"][..], args].concat());
        for (section, want) in [".debug_info", ".debug_ranges", ".foo"]
            .into_iter()
            .zip(want)
        {
            assert!(
                words(&exe, section).starts_with(&want[..17]),
                "{args:?} {section}: {}",
                words(&exe, section)
            );
        }
    }
    let (_, out) = t.link(&["-z", "dead-reloc-in-nonalloc=.foo"]);
    assert!(!out.status.success());
}

/// gold's `--weak-unresolved-symbols`: a reference nothing defines is weak,
/// so the link succeeds, the program reads 0 for it, and a dynamic image
/// lists it as a weak undefined symbol, as gold writes it.
#[test]
fn weak_unresolved_symbols_turns_missing_references_weak() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "wu.c",
        "#include <stdio.h>\nextern int missing(void);\n\
         int main(void){ int (*volatile f)(void) = missing;\n\
         printf(\"%d\\n\", f == 0); return 0; }\n",
    );
    let exe = t.path("wu");
    let out = driver(&t, "gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "a missing function links only when made weak"
    );
    output_ok(
        driver(&t, "gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg("-Wl,--weak-unresolved-symbols"),
        "gcc/bald",
    );
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "1\n");
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    let line = dynsym
        .lines()
        .find(|line| line.ends_with(" missing"))
        .unwrap();
    assert!(line.contains("WEAK") && line.contains("UND"), "{line}");
}

/// Assembler temporaries (`.L` locals an `as -L` object keeps) reach
/// `.symtab` as GNU ld's discard modes say: by default all but those in
/// SHF_MERGE sections, none under `-X`, every one under `--discard-none`,
/// each at its (merged) address.
#[test]
fn discard_modes_choose_the_temporaries_symtab_keeps() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "lt.s",
        ".globl _start\n.text\n_start: .Ltext: nop\n.L2: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.Lstr: .asciz \"hello\"\n.Lstr2: .asciz \"lo\"\n.data\n.quad .Lstr\n.quad .Lstr2\n",
    );
    let object = t.path("lt.o");
    output_ok(
        Command::new("as")
            .arg("-L")
            .arg("-o")
            .arg(&object)
            .arg(&src),
        "as -L",
    );
    let exe = t.path("out");
    let symbols = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(args)
            .arg("-o")
            .arg(&exe)
            .arg(&object)
            .output()
            .unwrap();
        assert_success(&out);
        let mut names: Vec<String> = static_symbol_names(&exe)
            .into_iter()
            .filter(|name| name.starts_with(".L"))
            .collect();
        names.sort();
        names
    };
    assert_eq!(symbols(&[]), [".L2", ".Ltext"]);
    assert!(symbols(&["-X"]).is_empty());
    assert_eq!(
        symbols(&["--discard-none"]),
        [".L2", ".Lstr", ".Lstr2", ".Ltext"]
    );
    // `.Lstr` names the merged "hello" the first data word points at.
    let data = readelf_stdout(&["-x", ".data"], &exe);
    let first = data
        .lines()
        .find(|l| l.trim_start().starts_with("0x"))
        .unwrap();
    let word = first.split_whitespace().nth(1).unwrap();
    let pointer = u32::from_str_radix(word, 16).unwrap().swap_bytes() as u64;
    assert_eq!(symbol_value(&exe, ".Lstr"), Some(pointer));
}

/// `--print-gc-sections` names what garbage collection removed, the way ld
/// names it — the same sections, in the same words.
#[test]
fn print_gc_sections_reports_what_was_removed() {
    if !x86_64_host() {
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "g.c",
        "#include <stdio.h>\n\
         int used_fn(void){return 1;}\n\
         int unused_fn(void){return 2;}\n\
         int unused_data[4] = {1,2,3,4};\n\
         int main(void){ printf(\"%d\\n\", used_fn()); return 0; }\n",
        &["-ffunction-sections", "-fdata-sections"],
    );
    let obj = t.objects[0].clone();
    let mut removed = Vec::new();
    for (tag, bald) in [("bald", true), ("gnu", false)] {
        let out = gcc(&t, bald)
            .arg("-o")
            .arg(t.path(&format!("g-{tag}.out")))
            .arg(&obj)
            .args(["-Wl,--gc-sections,--print-gc-sections"])
            .output()
            .unwrap();
        assert_success(&out);
        // Both linkers write it as `<tool>: removing unused section '<name>'
        // in file '<file>'`; the name is what has to agree.
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&out.stderr).lines())
            .filter_map(|l| l.split_once("removing unused section '"))
            .filter_map(|(_, rest)| rest.split_once('\'').map(|(n, _)| n.to_string()))
            .collect();
        names.sort();
        assert!(!names.is_empty(), "{tag} reported nothing removed");
        removed.push(names);
    }
    // The dead function and its data, in both; the lists differ in which
    // empty crt sections and merged constants they mention.
    for want in [".text.unused_fn", ".data.unused_data"] {
        for (tag, list) in [("bald", &removed[0]), ("gnu", &removed[1])] {
            assert!(
                list.iter().any(|n| n == want),
                "{tag} did not report {want}: {list:?}"
            );
        }
    }
    // And nothing live is claimed as removed.
    for live in [".text.used_fn", ".text.main"] {
        assert!(
            !removed[0].iter().any(|n| n == live),
            "bald reported live {live}"
        );
    }
}

/// The `-z` requests that reach the loader: DT_FLAGS_1 bits by name, and the
/// stack size, both as ld emits them.
#[test]
fn z_keywords_reach_the_dynamic_flags_and_the_stack() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(&t, "z.c", "int zfn(void){return 1;}\n");
    let so = t.path("z.so");
    output_ok(
        driver(&t, "gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .args(["-Wl,-z,nodelete,-z,interpose,-z,origin,-z,nodlopen"]),
        "gcc/bald",
    );
    let text = readelf_stdout(&["-dW"], &so);
    for want in ["NODELETE", "NOOPEN", "ORIGIN", "INTERPOSE"] {
        assert!(text.contains(want), "DT_FLAGS_1 is missing {want}:\n{text}");
    }
    // -z origin sets the old DT_FLAGS bit too, for a loader that predates
    // DT_FLAGS_1.
    assert!(
        text.lines()
            .any(|l| l.contains("(FLAGS)") && l.contains("ORIGIN")),
        "DT_FLAGS is missing ORIGIN:\n{text}"
    );

    let exe = t.path("z.out");
    let msrc = write_file(&t, "zm.c", "int main(void){return 0;}\n");
    output_ok(
        driver(&t, "gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&msrc)
            .args(["-Wl,-z,stack-size=0x800000"]),
        "gcc/bald",
    );
    let stack = readelf_stdout(&["-lW"], &exe)
        .lines()
        .find(|l| l.contains("GNU_STACK"))
        .expect("no PT_GNU_STACK")
        .to_string();
    assert!(
        stack.contains("0x800000"),
        "stack size not requested: {stack}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // An unknown keyword warns, as in GNU ld and lld, rather than failing
    // the link or silently swallowing a typo.
    let mut t2 = TestDir::new();
    t2.compile("zz.s", ".globl _start\n_start:\n ret\n", &[]);
    let (_, out) = t2.link(&["-z", "bogus-keyword"]);
    assert!(out.status.success());
    assert_stderr_has(&out, "-z bogus-keyword ignored");
    let (_, out) = t2.link(&["-z", "bogus-keyword", "--fatal-warnings"]);
    assert!(!out.status.success());
    // `-z nognustack` is lld's: GNU ld 2.44 warns that it is ignored and
    // decides PT_GNU_STACK as ever (the lld behaviour, no header at all, is
    // covered in elf_tls_exclude_stack.rs). `zz.o` has no .note.GNU-stack,
    // so there is no header without a stack size, and with one the missing
    // note makes it executable (elf_aggregate_contributors.rs compares more).
    let headers = |exe: &Path| readelf_stdout(&["-lW"], exe);
    assert!(!headers(&t2.link_ok(&[])).contains("GNU_STACK"));
    for (extra, header) in [(&[][..], false), (&["-z", "stack-size=0x100000"][..], true)] {
        let (exe, out) = t2.link(&[&["-z", "nognustack"][..], extra].concat());
        assert!(out.status.success());
        assert_stderr_has(&out, "-z nognustack ignored");
        let stack = headers(&exe);
        let stack = stack.lines().find(|line| line.contains("GNU_STACK"));
        assert_eq!(stack.is_some(), header, "{stack:?}");
        if header {
            assert!(stack.unwrap().contains("RWE"), "{stack:?}");
            assert_stderr_has(
                &out,
                "missing .note.GNU-stack section implies executable stack",
            );
        }
    }
    // GNU ld knows nothing of lld's dynamic relocation format: it warns
    // that -z rel and -z rela are ignored, on any target, and links.
    let mut t3 = TestDir::new();
    t3.compile("r32.s", ".data\n.long foo\n", &["-m32"]);
    let x86_64 = (&t2, vec![]);
    let i386 = (&t3, vec!["-m", "elf_i386", "-shared"]);
    for (t, target) in [&x86_64, &i386] {
        for keyword in ["rel", "rela"] {
            let args = [&target[..], &["-z", keyword]].concat();
            let (_, out) = t.link(&args);
            assert_success(&out);
            assert_stderr_has(&out, &format!("-z {keyword} ignored"));
            if let Ok(bfd) = Command::new("ld.bfd")
                .args(&args)
                .args(&t.objects)
                .arg("-o")
                .arg(t.path("out.bfd"))
                .output()
            {
                assert_success(&bfd);
                assert_stderr_has(&bfd, &format!("-z {keyword} ignored"));
            }
        }
    }
    // Run as ld.lld, bald takes the format where it is the one bald writes:
    // -z rela on x86-64, -z rel on i386, as ld.lld writes them. The other
    // is refused on i386 too, where ld.lld writes .rela.dyn.
    let ld_lld = t3.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &ld_lld).unwrap();
    let lld = |t: &TestDir, args: &[&str]| {
        let out = Command::new(&ld_lld)
            .args(args)
            .args(&t.objects)
            .arg("-o")
            .arg(t.path("out.lld"))
            .output()
            .unwrap();
        (t.path("out.lld"), out)
    };
    let (_, out) = lld(&t2, &["-z", "rela", "--fatal-warnings"]);
    assert_success(&out);
    let (_, out) = lld(&t2, &["-z", "rel"]);
    assert!(!out.status.success());
    assert_stderr_has(&out, "-z rel is not implemented for X86_64");
    let (lib, out) = lld(
        &t3,
        &["-m", "elf_i386", "-shared", "-z", "rel", "--fatal-warnings"],
    );
    assert_success(&out);
    assert!(readelf_stdout(&["-SW"], &lib).contains(".rel.dyn"));
    let (_, out) = lld(&t3, &["-m", "elf_i386", "-shared", "-z", "rela"]);
    assert!(!out.status.success());
    assert_stderr_has(&out, "-z rela is not implemented for X86");
    // An executable, a PIE included, takes none of the flags that describe
    // a library being loaded, as GNU ld drops them.
    let flags = [
        "-z",
        "initfirst",
        "-z",
        "nodelete",
        "-z",
        "nodlopen",
        "-z",
        "now",
    ];
    let (pie, out) = t2.link(&[&["-pie"], &flags[..]].concat());
    assert!(out.status.success());
    let dynamic = readelf_stdout(&["-dW"], &pie);
    let flags_1 = (dynamic.lines())
        .find(|l| l.contains("(FLAGS_1)"))
        .unwrap_or_default();
    assert!(
        flags_1.contains("NOW") && flags_1.contains("PIE"),
        "{dynamic}"
    );
    for absent in ["INITFIRST", "NODELETE", "NOOPEN"] {
        assert!(!flags_1.contains(absent), "{dynamic}");
    }
}

/// `--orphan-handling` reports a section the script never named — the check
/// a kernel-style build runs so its script accounts for the whole image.
#[test]
fn orphan_handling_reports_sections_the_script_did_not_name() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "o.c",
        "__attribute__((section(\".weird\"))) int w = 3;\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        &["-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = write_file(
        &t,
        "o.ld",
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text*) }\n  .data : { *(.data*) }\n}\n",
    );
    let sc = script.to_str().unwrap().to_string();

    let (_, out) = t.link(&["-T", &sc, "--orphan-handling=warn"]);
    assert_success(&out);
    assert_stderr_has(&out, "orphan section `.weird'");

    let (_, out) = t.link(&["-T", &sc, "--orphan-handling=error"]);
    assert!(!out.status.success(), "error mode must fail the link");
    assert_stderr_has(&out, "error[invalid-invocation]");
    assert_stderr_has(&out, "orphan section `.weird'");

    // Silent by default, which is what every ordinary link expects.
    let (_, out) = t.link(&["-T", &sc]);
    assert_success(&out);
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("orphan"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // And `discard` drops them (its own test checks against ld's set).
    let exe = t.link_ok(&["-T", &sc, "--orphan-handling=discard"]);
    assert!(
        !section_table(&exe).iter().any(|(n, _, _)| n == ".weird"),
        "discard left the orphan in place"
    );
}

/// `--dependency-file` lists every input the link opened — including the
/// ones only the linker knows, which is the point — in a rule make accepts.
#[test]
fn dependency_file_lists_every_input_the_link_opened() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let member = t.compile("dm.c", "int helper(void){return 3;}\n", &[]);
    t.objects.clear();
    let archive = t.archive("libdep.a", &[&member], "crs");
    t.objects.clear();
    t.compile(
        "dmain.c",
        "extern int helper(void);\nint main(void){return helper()-3;}\n",
        &[],
    );
    let dep = t.path("out.d");
    let exe = t.link_ok(&[
        "-e",
        "main",
        &format!("--dependency-file={}", dep.display()),
        archive.to_str().unwrap(),
    ]);
    let text = std::fs::read_to_string(&dep).expect("no dependency file");

    // The rule names the output, and every input under it — the archive
    // included, which the command line named only through the linker.
    let (head, rest) = text.split_once('\n').unwrap_or((&text, ""));
    assert!(head.starts_with(&format!("{}:", exe.display())), "{head}");
    for input in [t.path("dmain.o"), archive] {
        assert!(
            text.contains(&input.display().to_string()),
            "{} is missing from:\n{text}",
            input.display()
        );
        // An empty rule per input: a deleted input must not break make.
        assert!(
            rest.contains(&format!("\n{}:\n", input.display())),
            "no empty rule for {}",
            input.display()
        );
    }
}

/// The `--dependency-file` rule lists the scripts the link read, and names
/// the output as the command line does: through a symbolic link, or
/// `/dev/null`, not the file or temporary the link wrote instead.
#[test]
fn dependency_file_lists_scripts_and_names_the_output_as_given() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("dmain.c", "int main(void){return 0;}\n", &[]);
    let script = write_file(&t, "marker.ld", "marker = 1;\n");
    std::fs::write(t.path("real"), b"").unwrap();
    let link = t.path("link");
    std::os::unix::fs::symlink(t.path("real"), &link).unwrap();
    for output in [link.as_path(), Path::new("/dev/null")] {
        let dep = t.path("out.d");
        let out = Command::new(bald_test_support_base::bald_executable())
            .arg("-o")
            .arg(output)
            .args(["-e", "main", "-T"])
            .arg(&script)
            .arg(format!("--dependency-file={}", dep.display()))
            .args(&t.objects)
            .output()
            .unwrap();
        assert_success(&out);
        let text = std::fs::read_to_string(&dep).unwrap();
        assert!(
            text.starts_with(&format!("{}: \\\n", output.display())),
            "{text}"
        );
        assert!(
            text.contains(&format!("\n{}:\n", script.display())),
            "{text}"
        );
    }
}

/// A report named `-` goes to standard output, as lld reads the name, not to
/// a file called `-`.
#[test]
fn reports_named_dash_go_to_standard_output() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("dmain.c", "int main(void){return 0;}\n", &[]);
    let dir = t.path("x").parent().unwrap().to_owned();
    let out = Command::new(bald_test_support_base::bald_executable())
        .current_dir(&dir)
        .args(["-o", "out", "-e", "main", "--why-extract=-", "-Map=-"])
        .args(&t.objects)
        .output()
        .unwrap();
    assert_success(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("reference\textracted\tsymbol\n"),
        "{stdout}"
    );
    assert!(stdout.contains("SECTION"), "{stdout}");
    assert!(!dir.join("-").exists());
}

/// `--why-live`: after garbage collection, the chain of references that kept
/// a symbol. The inverse of `--print-gc-sections`, and the question a build
/// trying to shrink an image actually asks.
#[test]
fn why_live_traces_the_chain_back_to_a_root() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "wl.c",
        r#"
static int leaf(void) { return 7; }
int middle(void) { return leaf(); }
int unused_thing(void) { return 99; }
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(middle() - 7));
    __builtin_unreachable();
}
"#,
        &[
            "-ffreestanding",
            "-fno-pic",
            "-ffunction-sections",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let exe = t.path("wl");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--gc-sections",
            "--why-live=middle",
            "--why-live=unused*",
            "-e",
            "_start",
            "-o",
        ])
        .arg(&exe)
        .args(&t.objects)
        .output()
        .expect("run bald");
    assert_success(&out);
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("live symbol: middle"), "{report}");
    assert!(report.contains("referenced by"), "{report}");
    assert!(report.contains(".text._start"), "{report}");
    assert!(report.contains("which is the entry point"), "{report}");
    // Nothing referenced `unused_thing`, so garbage collection took it and
    // there is no chain to print.
    assert!(!report.contains("unused_thing"), "{report}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// An object that asks for a library through `.deplibs` — what clang writes
/// for `#pragma comment(lib, "m")` — gets it. The test is a program that
/// calls into the library it asked for and nothing else names.
#[test]
fn dependent_libraries_are_added_to_the_link() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "dep.c",
        "#pragma comment(lib, \"m\")\n#include <math.h>\n#include <stdio.h>\n         int main(void){ double v = sqrt(16.0); printf(\"%.0f\\n\", v);\n         return v == 4.0 ? 0 : 1; }\n",
    );
    let obj = t.path("dep.o");
    let cc = Command::new("clang")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output();
    let has_section = match &cc {
        Ok(out) if out.status.success() => readelf_stdout(&["-S", "-W"], &obj).contains(".deplibs"),
        _ => false,
    };
    if !has_section {
        eprintln!("note: no compiler here emits .deplibs, skipping");
        return;
    }
    if !Path::new(GLIBC_DIR).join("Scrt1.o").exists() {
        eprintln!("skipping: no glibc startup files");
        return;
    }
    let Some(gcc) = gcc_dir() else {
        eprintln!("skipping: no GCC startup files");
        return;
    };
    let link = |extra: &[&str], out_name: &str| -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(out_name))
            .arg(format!("{GLIBC_DIR}/Scrt1.o"))
            .arg(format!("{GLIBC_DIR}/crti.o"))
            .arg(gcc.join("crtbeginS.o"))
            .arg("-L")
            .arg(gcc)
            .arg(format!("-L{GLIBC_DIR}"))
            .arg("-L/lib/x86_64-linux-gnu")
            .arg(&obj)
            .args(["-lc", "-lgcc"])
            .arg(gcc.join("crtendS.o"))
            .arg(format!("{GLIBC_DIR}/crtn.o"))
            .args(["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-pie"])
            .args(extra)
            .output()
            .expect("run bald")
    };
    let out = link(&[], "with-deplibs");
    assert_success(&out);
    let exe = t.path("with-deplibs");
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "4\n");
    assert_eq!(ran.status.code(), Some(0));
    // The library the object asked for is in the output's dependencies, and
    // nothing on the command line put it there.
    let dynamic = readelf_stdout(&["-d", "-W"], &exe);
    assert!(dynamic.contains("libm.so"), "{dynamic}");
    // Nothing is said about it: obeying a request is not a warning.
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("deplibs"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // And a build that does not want them says so, and then the reference
    // the library would have satisfied is undefined — which is the proof
    // the option is what added it.
    let out = link(&["--no-dependent-libraries"], "without-deplibs");
    assert!(!out.status.success());
    assert_stderr_has(&out, "sqrt");
}

/// A link of a few hundred inputs takes the automatic two-stage route (its
/// own expansion pool), which must add an object's `.deplibs` request as
/// the ordinary route does; it once skipped them, and the library an object
/// asked for was never read.
#[test]
fn dependent_libraries_are_added_on_the_two_stage_route() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let assemble = |name: &str, source: &str| {
        let src = write_file(&t, &format!("{name}.s"), source);
        let obj = t.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output();
        out.is_ok_and(|out| out.status.success()).then_some(obj)
    };
    let Some(main) = assemble(
        "main",
        ".section .deplibs,\"MS\",@llvm_dependent_libraries,1\n.asciz \"dep\"\n\
         .text\n.globl _start\n_start:\n call depfun\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
    ) else {
        eprintln!("note: no assembler here writes .deplibs, skipping");
        return;
    };
    let dep = assemble(
        "dep",
        ".text\n.globl depfun\ndepfun:\n mov $42, %eax\n ret\n",
    )
    .unwrap();
    let filler = assemble("fill", ".data\n.byte 1\n").unwrap();
    output_ok(
        Command::new("ar")
            .arg("rcs")
            .arg(t.path("libdep.a"))
            .arg(&dep),
        "ar",
    );
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .env_remove("RAYON_NUM_THREADS")
        .args(["--no-fork", "--stats", "-o"])
        .arg(t.path("out"))
        .arg(&main)
        .args(std::iter::repeat_n(&filler, 320))
        .arg("-L")
        .arg(t.dir.path())
        .output()
        .unwrap();
    assert_success(&out);
    if !String::from_utf8_lossy(&out.stderr).contains("bootstrap-pool") {
        eprintln!("skipping: this host is too narrow for the two-stage route");
        return;
    }
    assert_eq!(run(&t.path("out")).status.code(), Some(42));
}

/// No option in the `--help` of ld, gold or lld is an "unknown flag" to bald:
/// each is implemented, accepted as a no-op, or refused by name.
#[test]
fn no_documented_option_of_another_linker_is_an_unknown_flag() {
    let mut checked = 0;
    for (linker, mut command) in [
        ("ld", Command::new("ld")),
        ("ld.gold", Command::new("ld.gold")),
        ("ld.lld", reference_lld(Flavor::LdLld)),
    ] {
        let Ok(help) = command.arg("--help").output() else {
            eprintln!("note: {linker} not installed, its options not checked");
            continue;
        };
        if !help.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&help.stdout);
        let mut options: Vec<&str> = text
            .lines()
            .filter_map(|line| {
                let word = line.trim_start().split([' ', '\t', '=', ',', '[']).next()?;
                (word.starts_with('-') && word.len() > 1).then_some(word)
            })
            .collect();
        options.sort_unstable();
        options.dedup();
        for option in options {
            // -o/-h/-v and the help itself would consume the probe or print
            // instead of parsing.
            if matches!(option, "-o" | "-h" | "--help" | "--version" | "-v" | "-V") {
                continue;
            }
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .arg(option)
                .output()
                .expect("run bald");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("unknown flag"),
                "{linker} documents {option}, and bald calls it unknown"
            );
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} options checked");
}

/// gold's `--debug` and the driver's `-fuse-ld` take a separate value,
/// which is not an input file.
#[test]
fn compatibility_options_consume_their_separate_values() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("cv.s", ".globl _start\n_start:\n ret\n", &[]);
    for args in [["--debug", "files"], ["-fuse-ld", "gold"]] {
        let (_, out) = t.link(&args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// lld checks its LTO options' values as it reads them, IR inputs or not,
/// and so does bald.
#[test]
fn lld_lto_option_values_are_checked_without_ir_inputs() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("lv.s", ".globl _start\n_start:\n ret\n", &[]);
    for (option, message) in [
        ("--lto-partitions=x", "number expected, but got 'x'"),
        ("--lto-partitions=0", "number of threads must be > 0"),
        ("--thinlto-jobs=x", "invalid job count: x"),
        // ld.lld reads both counts in radix 10.
        ("--thinlto-jobs=0x10", "invalid job count: 0x10"),
        ("--lto-partitions=0x10", "number expected, but got '0x10'"),
        // ld.lld 23 keeps the count in 32 bits, where this is 0.
        (
            "--lto-partitions=4294967296",
            "number of threads must be > 0",
        ),
        ("--thinlto-jobs=4294967296", "invalid job count: 4294967296"),
        ("--thinlto-cache-policy=x", "Unknown key: 'x'"),
        ("--mllvm=x", "Unknown command line argument 'x'"),
    ] {
        let (_, out) = t.link(&[option]);
        assert!(!out.status.success(), "{option}");
        assert_stderr_has(&out, message);
    }
    let (_, out) = t.link(&[
        "--thinlto-jobs=all",
        "--thinlto-cache-policy=cache_size=10%",
    ]);
    assert!(out.status.success());
    // A leading zero is decimal, and an empty job count is lld's default.
    for option in [
        "--thinlto-jobs=08",
        "--lto-partitions=08",
        "--lto-partitions=4294967297",
        "--lto-partitions=-1",
        "--thinlto-jobs=4294967295",
        "--thinlto-jobs=",
    ] {
        let (_, out) = t.link(&[option]);
        assert!(out.status.success(), "{option}");
    }
}

/// `-l` finds a shared library before an archive, as `--help` says.
#[test]
fn help_describes_the_library_search() {
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--help")
        .output()
        .expect("run bald");
    let text = String::from_utf8_lossy(&out.stdout);
    let line = (text.lines())
        .find(|l| l.trim_start().starts_with("-l <name>"))
        .unwrap_or_default();
    assert!(line.contains("lib<name>.so, else lib<name>.a"), "{text}");
}

/// GNU ld's ELF emulations know none of its PE emulation's options: an
/// ELF link refuses `--dynamicbase` and its kind by name.
#[test]
fn elf_links_refuse_pe_options() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let src = write_file(&t, "e.c", "int main(void) { return 0; }\n");
    let obj = t.path("e.o");
    output_ok(
        Command::new("cc").args(["-c", "-o"]).arg(&obj).arg(&src),
        "cc",
    );
    t.objects.push(obj);
    for option in ["--dynamicbase", "--nxcompat", "--heap=4096", "--pdb=x.pdb"] {
        let output = t.path("e");
        let (_, out) = t.link(&[option, "-o", output.to_str().unwrap()]);
        assert!(!out.status.success(), "{option}");
        let flag = option.split('=').next().unwrap();
        assert_stderr_has(&out, &format!("unknown flag: {flag}"));
    }
}

/// `--no-gnu-unique` writes a unique symbol as an ordinary global: the
/// once-only rule is what keeps a dlclosed library's static data alive, so
/// dropping it is a request and never a default (GNU ld keeps them, and so
/// does bald).
#[test]
fn no_gnu_unique_writes_plain_globals() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let src = write_file(
        &t,
        "uniq.cc",
        "template <typename T> struct S { static int counter; };\n         template <typename T> int S<T>::counter = 7;\n         int get(){ return S<int>::counter; }\n",
    );
    let obj = t.path("uniq.o");
    let cc = Command::new("c++")
        .args(["-fPIC", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("c++");
    if !cc.status.success() {
        eprintln!("note: no c++ compiler, skipping");
        return;
    }
    let unique_count = |path: &Path| -> usize {
        readelf_stdout(&["-s", "-W"], path)
            .lines()
            .filter(|l| l.contains("UNIQUE"))
            .count()
    };
    let obj_unique = unique_count(&obj);
    if obj_unique == 0 {
        eprintln!("note: this compiler emits no STB_GNU_UNIQUE, skipping");
        return;
    }
    t.objects.push(obj);
    let kept = t.path("kept.so");
    let (_, out) = t.link(&["-shared", "-o", kept.to_str().unwrap()]);
    assert_success(&out);
    assert!(unique_count(&kept) > 0, "the default must keep them");
    let dropped = t.path("dropped.so");
    let (_, out) = t.link(&[
        "-shared",
        "--no-gnu-unique",
        "-o",
        dropped.to_str().unwrap(),
    ]);
    assert_success(&out);
    assert_eq!(unique_count(&dropped), 0);
}

/// `--undefined-glob` is `-u` over a pattern: every archive member defining a
/// matching symbol joins the link, and nothing else does.
#[test]
fn undefined_glob_extracts_every_matching_member() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let alpha = t.obj("uga.c", "int plugin_alpha(void){return 1;}\n", PLAIN);
    let beta = t.obj("ugb.c", "int plugin_beta(void){return 2;}\n", PLAIN);
    let other = t.obj("ugc.c", "int other_thing(void){return 3;}\n", PLAIN);
    t.compile(
        "ugmain.c",
        r#"
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(0));
    __builtin_unreachable();
}
"#,
        PLAIN,
    );
    t.archive("libug.a", &[&alpha, &beta, &other], "crs");
    let defined = |exe: &Path, name: &str| -> bool {
        let out = Command::new("nm").arg(exe).output().expect("nm");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.ends_with(&format!(" T {name}")))
    };
    let plain = t.link_ok(&[]);
    assert!(!defined(&plain, "plugin_alpha"));
    let forced = t.link_ok(&["--undefined-glob=plugin_*"]);
    assert!(defined(&forced, "plugin_alpha"), "alpha not extracted");
    assert!(defined(&forced, "plugin_beta"), "beta not extracted");
    assert!(
        !defined(&forced, "other_thing"),
        "other_thing was pulled in too"
    );
    assert_eq!(run(&forced).status.code(), Some(0));
}

/// `--error-limit`: a build reading the first error does not want the other
/// four thousand, and one that does can ask for them.
#[test]
fn error_limit_trims_the_list_and_says_so() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::new();
    for i in 0..30 {
        source.push_str(&format!("extern int f{i}(void);\n"));
    }
    source.push_str("void _start(void){ int n = 0;\n");
    for i in 0..30 {
        source.push_str(&format!("  n += f{i}();\n"));
    }
    source.push_str("  __asm__ volatile(\"syscall\" :: \"a\"(60), \"D\"(n));\n                     __builtin_unreachable(); }\n");
    t.compile("el.c", &source, PLAIN);
    let count = |args: &[&str]| -> (usize, String) {
        let (_, out) = t.link(args);
        assert!(!out.status.success());
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        (
            text.lines()
                .filter(|l| l.contains("undefined symbol"))
                .count(),
            text,
        )
    };
    let (default, text) = count(&[]);
    assert_eq!(default, 20, "{text}");
    assert!(text.contains("too many errors"), "{text}");
    assert_eq!(count(&["--error-limit=3"]).0, 3);
    let (all, text) = count(&["--error-limit=0"]);
    assert_eq!(all, 30, "{text}");
    assert!(!text.contains("too many errors"), "{text}");
}

/// `--use-android-relr-tags`: the same RELR bitmap, under the tag numbers
/// Android's loader learned before the generic ABI adopted the feature.
#[test]
fn android_relr_tags_are_androids_numbers() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::from("static int a,b,c,d,e,f,g,h;\n");
    source.push_str("int *table[] = {&a,&b,&c,&d,&e,&f,&g,&h};\n");
    source.push_str("int *table2[] = {&a,&b,&c,&d,&e,&f,&g,&h};\n");
    t.compile("relr.c", &source, &["-fPIC"]);
    let dynamic = |path: &Path| readelf_stdout(&["-d", "-W"], path);
    let sections = |path: &Path| readelf_stdout(&["-S", "-W"], path);
    // RELR needs a loader that supports it, which bald checks for by looking
    // for glibc's marker version; link against the system libc so the
    // ordinary path is taken.
    let libc = Path::new(GLIBC_DIR).join("libc.so.6");
    if !libc.exists() {
        eprintln!("note: no {} to link against, skipping", libc.display());
        return;
    }
    let libc = libc.to_str().unwrap().to_string();
    let generic = t.path("generic.so");
    let (_, out) = t.link(&[
        "-shared",
        "--pack-dyn-relocs=relr",
        &libc,
        "-o",
        generic.to_str().unwrap(),
    ]);
    assert_success(&out);
    if !sections(&generic).contains(".relr.dyn") {
        eprintln!("note: this libc does not advertise RELR support, skipping");
        return;
    }
    assert!(
        dynamic(&generic).contains("(RELR)"),
        "{}",
        dynamic(&generic)
    );

    let android = t.path("android.so");
    let (_, out) = t.link(&[
        "-shared",
        "--pack-dyn-relocs=relr",
        "--use-android-relr-tags",
        &libc,
        "-o",
        android.to_str().unwrap(),
    ]);
    assert_success(&out);
    let dyn_text = dynamic(&android);
    assert!(!dyn_text.contains("(RELR)"), "{dyn_text}");
    for tag in ["6fffe000", "6fffe001", "6fffe003"] {
        assert!(dyn_text.contains(tag), "{tag} missing from:\n{dyn_text}");
    }
    // The section type moves with the tags, entry size and all.
    let sec = sections(&android);
    let line = sec
        .lines()
        .find(|l| l.contains(".relr.dyn"))
        .unwrap_or_else(|| panic!("{sec}"));
    assert!(
        line.contains("fffff00") || line.contains("ANDROID_RELR"),
        "{line}"
    );
    assert!(line.split_whitespace().any(|f| f == "08"), "{line}");
}

/// `.eh_frame` is read-only and its relocations are applied by the frame
/// writer, so nothing there becomes a dynamic relocation. As lld does, a
/// position-independent output refuses an absolute personality or LSDA
/// pointer, and a shared library a PC-relative one to a preemptible
/// symbol, instead of leaving the field pointing at nothing.
#[test]
fn eh_frame_pointers_a_pic_output_cannot_hold_are_refused() {
    if !x86_64_host() {
        return;
    }
    let cases = [
        // absptr personality, as non-PIC code writes it.
        ("0x00, my_pers", "-pie", "R_X86_64_64 against `my_pers`"),
        ("0x03, my_pers", "-shared", "R_X86_64_32 against `my_pers`"),
        // pcrel to the routine itself: preemptible in a library.
        (
            "0x1b, my_pers",
            "-shared",
            "R_X86_64_PC32 against `my_pers` cannot bind to a preemptible symbol",
        ),
    ];
    for (personality, mode, needle) in cases {
        let mut t = TestDir::new();
        t.compile(
            "f.s",
            &format!(
                "\t.text\n\t.globl foo, my_pers\nmy_pers: ret\nfoo:\n\t.cfi_startproc\n\
                 \t.cfi_personality {personality}\n\tret\n\t.cfi_endproc\n"
            ),
            &[],
        );
        let (_, out) = t.link(&[mode, "-e", "foo"]);
        assert!(!out.status.success(), "{personality} {mode} linked");
        assert_stderr_has(&out, needle);
        assert_stderr_has(&out, "recompile with -fPIC");
    }
    // The executable takes the absolute pointer.
    let mut t = TestDir::new();
    t.compile(
        "f.s",
        "\t.text\n\t.globl foo, my_pers\nmy_pers: ret\nfoo:\n\t.cfi_startproc\n\
         \t.cfi_personality 0x00, my_pers\n\tret\n\t.cfi_endproc\n",
        &[],
    );
    t.link_ok(&["-e", "foo"]);
}

/// Discarded TLS debug offsets hold the literal tombstone even with live TLS.
#[test]
fn dead_tls_offsets_do_not_subtract_the_tls_base_from_tombstones() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("dead-tls.s", ".globl _start, live\n.section .text._start,\"ax\"\n_start: ret\n.section .tdata.live,\"awT\",@progbits\n.type live,@tls_object\nlive: .quad 1\n.section .tdata.dead,\"awT\",@progbits\n.type dead,@tls_object\ndead: .quad 2\n.section .debug_info,\"\",@progbits\n.quad dead@dtpoff + 7\n.long dead@dtpoff + 9\n", &[]);
    for (rules, expected) in [
        (Vec::new(), "00000000 00000000 00000000"),
        (
            vec![
                "-z",
                "dead-reloc-in-nonalloc=.debug_info=0xffffffffffffffff",
            ],
            "ffffffff ffffffff ffffffff",
        ),
        (
            vec![
                "-z",
                "dead-reloc-in-nonalloc=.debug_info=0x123456789abcdef0",
            ],
            "f0debc9a 78563412 f0debc9a",
        ),
    ] {
        let mut flags = vec!["--gc-sections", "-u", "live"];
        flags.extend(rules);
        let exe = t.link_ok(&flags);
        let dump = readelf_stdout(&["-x", ".debug_info"], &exe);
        assert!(dump.contains(expected), "{flags:?}: {dump}");
    }
}
