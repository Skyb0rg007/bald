//! Windows PE/COFF archive and COMDAT tests.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{
    P, assert_runs_42, assert_windows_exit, bald, bald_as_lld_link, contains_bytes, file_has_u64,
    has, header_field, hex, lld_link, pe_command, pe_data_directory, pe_has_section, pe_section,
    pe_section_bytes, read_u32, readobj, run, run_err, stderr, tools,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[test]
fn defaultlib_primary_definition_replaces_a_previous_fallback() {
    if !tools() {
        return;
    }
    let t = P::new();
    let archive = |name: &str, source: &str| {
        let object = t.cc(&format!("{name}.c"), source);
        t.llvm_ar(&format!("{name}.lib"), &[&object])
    };
    let fallback = archive(
        "fallback",
        "volatile unsigned long long fallback_marker = 0x18395abcde76102fULL; int fallback(void) { return fallback_marker ? 7 : 0; }",
    );
    archive(
        "unused",
        "#pragma comment(lib, \"missing_dormant_library\")\nint unused(void) { return 1; }",
    );
    archive(
        "primary",
        "volatile unsigned long long primary_marker = 0x971238efab6450cdULL; int primary(void) { return primary_marker ? 42 : 0; }",
    );
    for with_primary in [false, true] {
        let source = format!(
            "#pragma comment(linker, \"/alternatename:primary=fallback\")\n#pragma comment(lib, \"unused\")\n{}\nint primary(void); int entry(void) {{ return primary(); }}",
            if with_primary {
                "#pragma comment(lib, \"primary\")"
            } else {
                ""
            }
        );
        let object = t.cc("root.c", &source);
        for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
            let image = t.path("result.exe");
            run(Command::new(linker)
                .env("LIB", "")
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF"])
                .arg(format!("/LIBPATH:{}", t.dir.path().display()))
                .arg(format!("/OUT:{}", image.display()))
                .arg(&object)
                .arg(&fallback));
            assert_eq!(file_has_u64(&image, 0x9712_38ef_ab64_50cd), with_primary);
            assert_eq!(file_has_u64(&image, 0x1839_5abc_de76_102f), !with_primary);
            if cfg!(windows) {
                assert_eq!(
                    Command::new(&image).status().unwrap().code(),
                    Some(if with_primary { 42 } else { 7 })
                );
            }
        }
    }
}

#[test]
fn defaultlib_reconsiders_failed_lookups_even_when_later_members_define_them() {
    if !tools() {
        return;
    }
    let t = P::new();
    let archive = |name: &str, source: &str| {
        let object = t.cc(&format!("{name}.c"), source);
        t.llvm_ar(&format!("{name}.lib"), &[&object])
    };
    let carrier = archive(
        "carrier",
        "int carrier(void) { return 1; } int primary(void) { return 7; }",
    );
    // Omit primary from the archive index, while retaining its definition in
    // the payload. A reference can miss before carrier pulls the same member.
    let mut bytes = std::fs::read(&carrier).unwrap();
    let index_size: usize = std::str::from_utf8(&bytes[56..66])
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let index = &mut bytes[68..68 + index_size];
    let offset = index
        .windows(8)
        .position(|name| name == b"primary\0")
        .unwrap();
    index[offset..offset + 7].copy_from_slice(b"omitted");
    std::fs::write(&carrier, bytes).unwrap();
    let late = archive("late", "int primary(void) { return 42; }");
    // `primary` misses carrier's index, so `late` is pulled for it whichever
    // reference comes first, and carrier (pulled for `carrier`) then defines
    // it a second time: lld-link reports the duplicate in every order.
    for calls in ["carrier() + primary()", "primary() + carrier()"] {
        let root = t.cc("root.c", &format!(
            "#pragma comment(lib, \"late\")\nint carrier(void); int primary(void); int entry(void) {{ return {calls}; }}"
        ));
        for explicit in [true, false] {
            for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
                let mut command = Command::new(&linker);
                command
                    .env("LIB", "")
                    .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF"])
                    .arg(format!("/LIBPATH:{}", t.dir.path().display()))
                    .arg(format!("/OUT:{}", t.path("result.exe").display()))
                    .arg(&root)
                    .arg(&carrier);
                if explicit {
                    command.arg(&late);
                }
                let output = command.output().unwrap();
                let log = stderr(&output);
                assert!(
                    !output.status.success()
                        && log.contains("duplicate")
                        && log.contains("primary"),
                    "{} {calls} explicit={explicit}: {log}",
                    linker.display()
                );
            }
        }
    }
}

#[test]
fn defaultlib_eager_objects_are_loaded_once_and_report_duplicates() {
    if !tools() {
        return;
    }
    let t = P::new();
    let root = t.cc(
        "root.c",
        "#pragma comment(linker, \"/defaultlib:late.obj\")\nint entry(void) { return 42; }",
    );
    t.cc("late.c", "int entry(void) { return 7; }");
    let unused = t.cc("unused.c", "int unused(void) { return 0; }");
    let library = t.llvm_ar("unused.lib", &[&unused]);
    let log = run_err(
        Command::new(bald_executable())
            .env("LIB", "")
            .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
            .arg(format!("/LIBPATH:{}", t.dir.path().display()))
            .arg(format!("/OUT:{}", t.path("result.exe").display()))
            .arg(root)
            .arg(library),
    );
    assert!(log.contains("duplicate") && log.contains("entry"), "{log}");
}

#[test]
fn repeated_archives_preserve_first_definitions_and_pdb_bytes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "repeat-main.c",
        "int answer(void); int entry(void) { return answer(); }",
        &["-g", "-gcodeview"],
    );
    let first = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "first.c",
        "int answer(void) { return 42; }",
        &["-g", "-gcodeview"],
    );
    let second = t.cc("second.c", "int answer(void) { return 7; }");
    let libraries = [
        t.llvm_ar("first.lib", &[&first]),
        t.llvm_ar("second.lib", &[&second]),
    ];
    let image = t.path("repeat.exe");
    let pdb = t.path("repeat.pdb");
    let mut reference = None;
    for order in [vec![0, 1], vec![0, 0, 1, 0, 1, 0]] {
        run(Command::new(bald_executable())
            .args([
                "/ENTRY:entry",
                "/SUBSYSTEM:CONSOLE",
                "/NODEFAULTLIB",
                "/DEBUG:FULL",
            ])
            .arg(format!("/OUT:{}", image.display()))
            .arg(format!("/PDB:{}", pdb.display()))
            .arg(&main)
            .args(order.into_iter().map(|i| &libraries[i])));
        let bytes = (std::fs::read(&image).unwrap(), std::fs::read(&pdb).unwrap());
        assert_eq!(reference.get_or_insert_with(|| bytes.clone()), &bytes);
        assert_runs_42(&image);
    }
    // Distinct object paths still diagnose duplicate definitions, even when
    // their bytes match. Repeating the same path follows lld-link's dedup.
    let copy = t.path("repeat-copy.obj");
    std::fs::copy(&main, &copy).unwrap();
    let error = run_err(
        Command::new(bald_executable())
            .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB"])
            .arg(format!("/OUT:{}", t.path("duplicate.exe").display()))
            .args([&main, &copy, &libraries[0]]),
    );
    assert!(error.contains("duplicate"));
}

#[test]
fn defaultlib_reuses_an_explicit_archive_outside_the_search_path() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = t.cc("default-main.c", "#pragma comment(lib, \"PYTHON311\")\nint answer(void); int entry(void) { return answer(); }");
    let implementation = t.cc("answer.c", "int answer(void) { return 42; }");
    std::fs::create_dir(t.path("private")).unwrap();
    let library = t.llvm_ar("private/python311.lib", &[&implementation]);
    for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
        let image = t.path("default.exe");
        run(Command::new(linker)
            .env("LIB", "")
            .current_dir(t.dir.path())
            .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
            .arg(format!("/OUT:{}", image.display()))
            .arg(&main)
            .arg(&library));
        assert_windows_exit(&image, 42);
    }
}

#[test]
fn bigobj_archive_and_wide_associative_comdat_sections_link() {
    if !tools() {
        return;
    }
    let t = P::new();
    let mut source = String::new();
    for index in 0..65540 {
        source.push_str(&format!(".section .pad${index},\"dr\"\n.byte 0\n"));
    }
    source.push_str(".section .text$entry,\"xr\",discard,entry\n.globl entry\nentry:\n movl marker(%rip), %eax\n retq\n.section .rdata$assoc,\"dr\",associative,entry\nmarker:\n .long 42\n");
    let obj = t.cc("big.s", &source);
    let bytes = std::fs::read(&obj).unwrap();
    assert_eq!(&bytes[..6], &[0, 0, 255, 255, 2, 0]);
    let library = t.llvm_ar("big.lib", &[&obj]);
    for input in [&obj, &library] {
        for linker in [bald_executable(), reference_lld_path(Flavor::LldLink)] {
            let image = t.path("big.exe");
            run(Command::new(linker)
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/OPT:REF,ICF"])
                .arg(format!("/OUT:{}", image.display()))
                .arg(input));
            let (_, data) = pe_section(&image, b".rdata");
            assert!(contains_bytes(&data, &42u32.to_le_bytes()));
            assert_windows_exit(&image, 42);
        }
    }
}

/// `.pdata` must be registered in the PE header and sorted by function start,
/// or unwinding cannot find a function's unwind info.
#[test]
fn exception_directory_is_registered_and_sorted() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    // Several functions that each get a RUNTIME_FUNCTION (a frame that spills).
    let o = t.cc(
        "u.c",
        r"
int g(int);
int a(int x){ int s=0; for(int i=0;i<x;i++) s+=g(i); return s; }
int b(int x){ int s=1; for(int i=0;i<x;i++) s*=g(i)+1; return s; }
int g(int x){ volatile int t[8]; for(int i=0;i<8;i++) t[i]=x+i; return t[x&7]; }
int mainCRTStartup(void){ return a(3) + b(2); }
",
    );
    let bald = t.link_bald("u.exe", "mainCRTStartup", &[&o]);

    let starts: Vec<u64> = readobj(&["--unwind"], &bald)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("StartAddress:"))
        // `name (0xADDR)` once the image has a symbol table, else `(0xADDR)`.
        .filter_map(|v| {
            let address = v.rsplit('(').next()?.trim_end_matches(')');
            u64::from_str_radix(address.trim().trim_start_matches("0x"), 16).ok()
        })
        .collect();
    assert!(
        starts.len() >= 3,
        "expected several RUNTIME_FUNCTIONs, got {}",
        starts.len()
    );
    assert!(
        starts.windows(2).all(|w| w[0] <= w[1]),
        ".pdata not sorted by start address: {starts:?}"
    );
    let size = |exe: &Path| header_field(exe, "ExceptionTableSize");
    assert!(
        !size(&bald).ends_with("0x0"),
        "exception directory not registered"
    );

    let lld = t.link_lld("u_lld.exe", "mainCRTStartup", &[&o]);
    assert_eq!(
        size(&bald),
        size(&lld),
        "exception table size differs from lld"
    );
}

/// Only static-library members that define a referenced symbol are pulled.
#[test]
fn static_archive_members_are_pulled_lazily() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let used = t.cc("used.c", "int lib_used(int x){ return x*100; }\n");
    let unused = t.cc("unused.c", "int lib_unused(int x){ return x+999; }\n");
    let lib = t.llvm_lib("mylib.lib", &[&used, &unused]);
    let m = t.cc(
        "m.c",
        "extern int lib_used(int); int mainCRTStartup(void){ return lib_used(3); }\n",
    );
    let bald = t.link_bald("m.exe", "mainCRTStartup", &[&m, &lib]);
    let lld = t.link_lld("m_lld.exe", "mainCRTStartup", &[&m, &lib]);

    // Pulling the unused member too would enlarge .text past lld's.
    let tsize = |exe: &Path| -> u64 {
        let mut in_text = false;
        for l in readobj(&["--sections"], exe).lines() {
            let tl = l.trim();
            if let Some(v) = tl.strip_prefix("Name:") {
                in_text = v.trim().starts_with(".text");
            } else if in_text && let Some(v) = tl.strip_prefix("VirtualSize:") {
                return hex(v);
            }
        }
        0
    };
    assert_eq!(
        tsize(&bald),
        tsize(&lld),
        ".text size differs — wrong archive members pulled"
    );
}

/// `/INCLUDE:symbol` is an archive-reachability root even without a
/// relocation; directives in a pulled member can force further members.
#[test]
fn include_directives_force_transitive_archive_members() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "include_root.c",
        r#"
#pragma comment(linker, "/INcLuDe:first_registration")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let first = t.cc(
        "include_first.c",
        r#"
#pragma comment(linker, "/include:second_registration")
unsigned long long first_registration = 0x13579bdf2468ace0ULL;
"#,
    );
    let second = t.cc(
        "include_second.c",
        "unsigned long long second_registration = 0x0f1e2d3c4b5a6978ULL;\n",
    );
    let unused = t.cc(
        "include_unused.c",
        "unsigned long long unused_registration = 0x8877665544332211ULL;\n",
    );
    let library = t.llvm_lib("registrations.lib", &[&first, &second, &unused]);

    let inputs = [root.as_path(), library.as_path()];
    let bald_image = t.link_bald("include.exe", "mainCRTStartup", &inputs);
    let lld_image = t.link_lld("include_lld.exe", "mainCRTStartup", &inputs);
    for image in [&bald_image, &lld_image] {
        assert!(
            file_has_u64(image, 0x1357_9bdf_2468_ace0),
            "{} did not pull the directly forced member",
            image.display()
        );
        assert!(
            file_has_u64(image, 0x0f1e_2d3c_4b5a_6978),
            "{} did not pull the transitively forced member",
            image.display()
        );
        assert!(
            !file_has_u64(image, 0x8877_6655_4433_2211),
            "{} eagerly pulled the unrelated member",
            image.display()
        );
    }

    let missing = t.cc(
        "include_missing.c",
        r#"
#pragma comment(linker, "/include:missing_registration")
int missing_entry(void){ return 0; }
"#,
    );
    let error = run_err(bald("missing_entry", &t.path("include_missing.exe")).arg(&missing));
    assert!(
        error.contains("undefined symbol `missing_registration` forced by /INCLUDE"),
        "{error}"
    );
    run_err(lld_link("missing_entry", &t.path("include_missing_lld.exe")).arg(&missing));
}

/// `/INCLUDE` of an import-library symbol keeps its descriptor and IAT entry
/// live without any relocation.
#[test]
fn include_directive_keeps_an_unreferenced_import() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("forced", &["ForcedImport"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let root = t.cc(
        "forced_import.c",
        r#"
#pragma comment(linker, "/include:ForcedImport")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let inputs = [root.as_path(), library.as_path()];
    let bald = t.link_bald("forced_import.exe", "mainCRTStartup", &inputs);
    let lld = t.link_lld("forced_import_lld.exe", "mainCRTStartup", &inputs);
    for image in [&bald, &lld] {
        let imports = readobj(&["--coff-imports"], image);
        assert!(
            imports.contains("ForcedImport"),
            "{} omitted the forced import:\n{imports}",
            image.display()
        );
    }
}

/// The entry point is a link root, so it may live only in a static library.
#[test]
fn archive_entry_symbol_is_pulled_without_an_eager_reference() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc(
        "entry.c",
        "int mainCRTStartup(void){ volatile int value = 42; return value; }\n",
    );
    let lib = t.llvm_lib("entry.lib", &[&entry]);
    let bald = t.link_bald("entry.exe", "mainCRTStartup", &[&lib]);
    let lld = t.link_lld("entry_lld.exe", "mainCRTStartup", &[&lib]);
    assert_ne!(header_field(&bald, "AddressOfEntryPoint"), "0x0");
    assert_eq!(
        header_field(&bald, "AddressOfEntryPoint"),
        header_field(&lld, "AddressOfEntryPoint"),
        "entry member placement differs from lld"
    );
}

/// An inline function emitted as COMDAT by two objects keeps one copy (and
/// drops the other's .pdata/.xdata), matching lld-link's .text.
#[test]
fn comdat_sections_are_deduplicated() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("inl.h"), "inline int si(int x){ return x*x + 1; }\n").unwrap();
    let mk = |name: &str, src: &str| t.cc_flags("x86_64-pc-windows-msvc", name, src, &["-O0"]);
    let o1 = mk(
        "c1.c",
        "#include \"inl.h\"\nint f1(int x){ return si(x)+1; }\n",
    );
    let o2 = mk(
        "c2.c",
        "#include \"inl.h\"\nextern int f1(int);\nint f2(int x){ return si(x)+2; }\n\
         int mainCRTStartup(void){ return f1(3)+f2(4); }\n",
    );
    let bald = t.link_bald("cd.exe", "mainCRTStartup", &[&o1, &o2]);
    let lld = t.link_lld("cd_lld.exe", "mainCRTStartup", &[&o1, &o2]);
    assert_eq!(
        pe_section_bytes(&bald, b".text"),
        pe_section_bytes(&lld, b".text"),
        ".text differs from lld after COMDAT dedup"
    );
}

/// Every selectable COMDAT mode, written in assembly so the selection metadata
/// is exact: bald and LLD agree on accepted and rejected pairs.
#[test]
fn comdat_selection_constraints_match_lld() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc("comdat_entry.c", "int entry(void){return 0;}\n");
    let make = |file: &str, key: &str, selection: &str, body: &str| -> PathBuf {
        t.cc(
            file,
            &format!(
                ".section .text${key},\"xr\",{selection},{key}\n.globl {key}\n{key}:\n{body}\n"
            ),
        )
    };

    let cases = [
        (
            "any",
            make("any1.s", "any_key", "discard", ".byte 0x11"),
            make("any2.s", "any_key", "discard", ".byte 0x22, 0x33"),
            true,
        ),
        (
            "same-size-equal",
            make("same1.s", "same_key", "same_size", ".byte 0x11"),
            make("same2.s", "same_key", "same_size", ".byte 0x22"),
            true,
        ),
        (
            "same-size-mismatch",
            make("size1.s", "size_key", "same_size", ".byte 0x11"),
            make("size2.s", "size_key", "same_size", ".byte 0x22, 0x33"),
            false,
        ),
        (
            "exact-equal",
            make("exact1.s", "exact_key", "same_contents", ".byte 0x44"),
            make("exact2.s", "exact_key", "same_contents", ".byte 0x44"),
            true,
        ),
        (
            "exact-mismatch",
            make("diff1.s", "diff_key", "same_contents", ".byte 0x44"),
            make("diff2.s", "diff_key", "same_contents", ".byte 0x45"),
            false,
        ),
        (
            "no-duplicates",
            make("one1.s", "one_key", "one_only", ".byte 0x55"),
            make("one2.s", "one_key", "one_only", ".byte 0x55"),
            false,
        ),
        (
            "conflicting-selection",
            make("kind1.s", "kind_key", "discard", ".byte 0x66"),
            make("kind2.s", "kind_key", "same_contents", ".byte 0x66"),
            false,
        ),
    ];

    for (name, first, second, should_succeed) in cases {
        let inputs = [&entry, &first, &second];
        let bald = bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console"])
            .arg(format!(
                "/out:{}",
                t.path(&format!("{name}-bald.exe")).display()
            ))
            .args(inputs)
            .output()
            .unwrap();
        let lld = lld_link("entry", &t.path(&format!("{name}-lld.exe")))
            .args(inputs)
            .output()
            .unwrap();
        assert_eq!(
            bald.status.success(),
            should_succeed,
            "bald {name}: {}",
            stderr(&bald)
        );
        assert_eq!(
            lld.status.success(),
            should_succeed,
            "lld-link {name}: {}",
            stderr(&lld)
        );
    }
}

/// LARGEST is not first-wins: a later, bigger leader replaces the earlier one
/// together with its associative sections.
#[test]
fn largest_comdat_and_associates_are_order_independent() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let small = t.cc(
        "small.s",
        r#"
.section .text$pick,"xr",largest,pick
.globl pick
pick:
  movl $1, %eax
  retq
.section .rdata$associate,"dr",associative,pick
small_marker:
  .long 0x76543210
"#,
    );
    let large = t.cc(
        "large.s",
        r#"
.section .text$pick,"xr",largest,pick
.globl pick
pick:
  movl $42, %eax
  retq
  .space 16, 0x90
.section .rdata$associate,"dr",associative,pick
large_marker:
  .long 0x12345678
"#,
    );
    let small_any = t.cc(
        "small-any.s",
        &std::fs::read_to_string(t.path("small.s"))
            .unwrap()
            .replace(",largest,pick", ",discard,pick"),
    );
    let large_any = t.cc(
        "large-any.s",
        &std::fs::read_to_string(t.path("large.s"))
            .unwrap()
            .replace(",largest,pick", ",discard,pick"),
    );
    let entry = t.cc(
        "largest_entry.c",
        "int pick(void);\nint entry(void){return pick()==42 ? 42 : 1;}\n",
    );
    let winner = 0x1234_5678u32.to_le_bytes();
    let loser = 0x7654_3210u32.to_le_bytes();

    for (name, inputs) in [
        (
            "small-any-first",
            [entry.as_path(), small_any.as_path(), large.as_path()],
        ),
        (
            "small-any-last",
            [entry.as_path(), large.as_path(), small_any.as_path()],
        ),
        (
            "large-any-first",
            [entry.as_path(), large_any.as_path(), small.as_path()],
        ),
        (
            "large-any-last",
            [entry.as_path(), small.as_path(), large_any.as_path()],
        ),
        (
            "largest-first",
            [entry.as_path(), large.as_path(), small.as_path()],
        ),
        (
            "largest-last",
            [entry.as_path(), small.as_path(), large.as_path()],
        ),
    ] {
        let bald = t.path(&format!("{name}-bald.exe"));
        run(bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console"])
            .arg(format!("/out:{}", bald.display()))
            .args(inputs));
        let lld = t.link_lld(&format!("{name}-lld.exe"), "entry", &inputs);
        for image in [&bald, &lld] {
            let image = std::fs::read(image).unwrap();
            assert!(contains_bytes(&image, &winner), "{name}");
            assert!(!contains_bytes(&image, &loser), "{name}");
        }
        if let Some(mut command) = pe_command(&bald) {
            assert_eq!(command.status().unwrap().code(), Some(42), "{name}");
        }
    }
}

/// Import-free images have no import directory, IAT or synthetic `.idata`.
#[test]
fn import_free_images_omit_import_sections_and_directories() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (tag, target, machine) in [
        ("amd64", "x86_64-pc-windows-msvc", "x64"),
        ("arm64", "aarch64-pc-windows-msvc", "arm64"),
    ] {
        let object = t.cc_target(
            target,
            &format!("no_imports_{tag}.c"),
            "void mainCRTStartup(void) {}\n",
        );
        let bald = t.link_bald(
            &format!("no_imports_{tag}.exe"),
            "mainCRTStartup",
            &[&object],
        );
        let lld = t.path(&format!("no_imports_{tag}_lld.exe"));
        run(lld_link("mainCRTStartup", &lld)
            .arg(format!("/machine:{machine}"))
            .arg(&object));
        for image in [&bald, &lld] {
            assert!(
                !pe_has_section(image, b".idata"),
                "{tag}: {}",
                image.display()
            );
            assert_eq!(pe_data_directory(image, 1), (0, 0));
            assert_eq!(pe_data_directory(image, 12), (0, 0));
        }
    }
}

#[test]
fn nonadjacent_static_comdat_leaders_remain_object_local() {
    if !tools() {
        return;
    }
    let t = P::new();
    let mut objects = Vec::new();
    for (name, value) in [("first", 20), ("second", 22)] {
        let object = t.cc_flags("x86_64-pc-windows-msvc", &format!("{name}.c"),
            &format!("static __declspec(noinline) int local_fn(void) {{ volatile int x = {value}; return x; }} int {name}(void) {{ return local_fn(); }}"),
            &["-ffunction-sections"]);
        let mut bytes = std::fs::read(&object).unwrap();
        let u32_at = |bytes: &[u8], at| read_u32(bytes, at) as usize;
        let u16_at = |bytes: &[u8], at: usize| {
            u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
        };
        let table = u32_at(&bytes, 8);
        let count = u32_at(&bytes, 12);
        let mut index = 0;
        let mut leader = None;
        while index < count {
            let at = table + index * 18;
            if &bytes[at..at + 8] == b"local_fn" {
                assert_eq!(bytes[at + 16], 3);
                assert_eq!(bytes[at + 17], 0);
                leader = Some(index);
                break;
            }
            index += 1 + bytes[at + 17] as usize;
        }
        let leader = leader.expect("missing local function symbol");
        let record = bytes[table + leader * 18..table + (leader + 1) * 18].to_vec();
        bytes.copy_within(
            table + (leader + 1) * 18..table + count * 18,
            table + leader * 18,
        );
        bytes[table + (count - 1) * 18..table + count * 18].copy_from_slice(&record);
        // Moving the local leader after all section records reproduces MSVC's
        // layout. Relocations retain the same logical symbol references.
        for section in 0..u16_at(&bytes, 2) {
            let at = 20 + section * 40;
            let reloc = u32_at(&bytes, at + 24);
            for slot in 0..u16_at(&bytes, at + 32) {
                let at = reloc + slot * 10 + 4;
                let old = u32_at(&bytes, at);
                let new = if old == leader {
                    count - 1
                } else if old > leader {
                    old - 1
                } else {
                    old
                };
                bytes[at..at + 4].copy_from_slice(&(new as u32).to_le_bytes());
            }
        }
        std::fs::write(&object, bytes).unwrap();
        objects.push(object);
    }
    objects.push(t.cc(
        "local-main.c",
        "int first(void); int second(void); int mainCRTStartup(void) { return first()+second(); }",
    ));
    let output = t.path("static-comdats.exe");
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/OPT:REF,ICF",
            "/ENTRY:mainCRTStartup",
            "/SUBSYSTEM:CONSOLE",
        ])
        .arg(format!("/OUT:{}", output.display()))
        .args(&objects));
    assert_runs_42(&output);
}

#[test]
fn explicit_rtti_comdat_key_wins_over_an_unwind_section_suffix() {
    if !tools() {
        return;
    }
    let t = P::new();
    let first = t.cc(
        "rtti-first.s",
        r#"
.section .text$x,"xr",discard,unrelated
.globl unrelated
unrelated: retq
.section .xdata$x,"dr",discard,shared_type
.globl shared_type
shared_type: .long 20
"#,
    );
    let second = t.cc(
        "rtti-second.s",
        r#"
.section .xdata,"dr",discard,shared_type
.globl shared_type
shared_type: .long 22
"#,
    );
    for (tag, a, b, expected) in [
        ("first", &first, &second, 20),
        ("second", &second, &first, 22),
    ] {
        let main = t.cc(&format!("{tag}-main.c"), &format!("extern int shared_type; int mainCRTStartup(void) {{ return shared_type=={expected} ? 42 : 1; }}"));
        for gc in [false, true] {
            let output = t.path(&format!("rtti-{tag}-{gc}.exe"));
            let mut cmd = Command::new(bald_executable());
            cmd.args(["--no-fork", "/ENTRY:mainCRTStartup", "/SUBSYSTEM:CONSOLE"])
                .arg(format!("/OUT:{}", output.display()))
                .args([a, b, &main]);
            if gc {
                cmd.arg("/OPT:REF,ICF");
            }
            run(&mut cmd);
            let reference = t.path(&format!("rtti-{tag}-{gc}-lld.exe"));
            let mut reference_cmd = lld_link("mainCRTStartup", &reference);
            reference_cmd.args([a, b, &main]);
            if gc {
                reference_cmd.arg("/OPT:REF,ICF");
            }
            run(&mut reference_cmd);
            for image in [&output, &reference] {
                assert!(!pe_has_section(image, b".xdata"));
                let (_, bytes) = pe_section(image, b".rdata");
                assert_eq!(read_u32(&bytes, 0), expected);
                assert_runs_42(image);
            }
        }
    }
}

/// A `wmain`/`wWinMain` program must pull the wide CRT startup member, even
/// when the application entry is itself lazy.
#[test]
fn infer_wide_crt_startup_before_archive_extraction() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    for (subsystem, user_entry, crt_entry) in [
        ("console", "wmain", "wmainCRTStartup"),
        ("windows", "wWinMain", "wWinMainCRTStartup"),
    ] {
        for lazy in [false, true] {
            let t = P::new();
            let app = t.cc("app.c", &format!("int {user_entry}(void) {{ return 42; }}"));
            let wide = t.cc(
                "wide.c",
                &format!(
                    "int {user_entry}(void); int {crt_entry}(void) {{ return {user_entry}(); }}"
                ),
            );
            let narrow = t.cc(
                "narrow.c",
                "int main(void); int mainCRTStartup(void) { return main(); }",
            );
            let mut members = vec![wide.as_path(), narrow.as_path()];
            if lazy {
                members.push(&app);
            }
            let library = t.llvm_lib("startup.lib", &members);
            let output = t.path("wide.exe");
            let mut command = Command::new(bald_executable());
            command
                .args(["/nodefaultlib", "/opt:ref"])
                .arg(format!("/subsystem:{subsystem}"))
                .arg(format!("/out:{}", output.display()))
                .arg(&library);
            if !lazy {
                command.arg(&app);
            }
            run(&mut command);
            assert_ne!(header_field(&output, "AddressOfEntryPoint"), "0x0");
            // An explicit entry remains authoritative even with a wide main.
            let custom = t.cc("custom.c", "int custom(void) { return 7; }");
            run(command.arg("/entry:custom").arg(custom));
        }
    }
}

#[test]
fn parallel_comdat_and_reachability_match_serial_on_a_large_cyclic_graph() {
    if !tools() {
        return;
    }
    let t = P::new();
    // Enough leaders and externals to use sharded merging and parallel GC.
    // Half the graph is a rooted cycle; the other half is an unreachable cycle.
    let mut roots = String::from(
        ".text\n.globl mainCRTStartup\nmainCRTStartup: jmp node0\n.section .rdata,\"dr\"\n",
    );
    // A wide rooted frontier exercises concurrent marking, including repeated
    // edges to the same targets. A single cycle alone drains one node at a time.
    for i in 0..512 {
        roots.push_str(&format!(".quad node{i}, node{i}, node0\n"));
    }
    let mut source = roots.clone();
    for i in 0..18000 {
        let next = if i == 8999 {
            0
        } else if i == 17999 {
            9000
        } else {
            i + 1
        };
        let shared = if i < 9000 { 8999 } else { 17999 };
        source.push_str(&format!(
            ".section .text$n{i},\"xr\",discard,node{i}\n.globl node{i}\nnode{i}: jmp node{next}\n.rva node{shared}\n"
        ));
    }
    let object = t.cc("graph.s", &source);
    // Duplicates force winner selection; the rooted cycle must keep exactly
    // the first object's definitions and its associated references.
    let duplicate = t.cc("duplicate.s", &source.replacen(&roots, "", 1));
    let mut images = Vec::new();
    for threads in [1, 4] {
        let output = t.path(&format!("graph-{threads}.exe"));
        run(Command::new(bald_executable())
            .env("RAYON_NUM_THREADS", threads.to_string())
            .args([
                "--no-fork",
                "/ENTRY:mainCRTStartup",
                "/SUBSYSTEM:CONSOLE",
                "/OPT:REF,NOICF",
                "/TIMESTAMP:0",
            ])
            .arg(format!("/OUT:{}", output.display()))
            .args([&object, &duplicate]));
        let (_, text) = pe_section(&output, b".text");
        // 9000 live nine-byte nodes plus the entry; file padding is below one
        // file-alignment unit and cannot hide another whole cycle.
        assert!((81005..81517).contains(&text.len()), "{}", text.len());
        images.push(std::fs::read(output).unwrap());
    }
    assert_eq!(images[0], images[1]);
}

#[test]
fn archive_prefetch_ignores_unused_malformed_members_but_rejects_selected_ones() {
    if !tools() || !has("llvm-ar") {
        return;
    }
    let t = P::new();
    let good = t.cc("good.c", "int good(void){return 42;}");
    let bad = t.cc("bad.c", "int bad(void){return 13;}");
    let root = t.cc("root.c", "int good(void); int entry(void){return good();}");
    let mut members = vec![bad];
    for i in 0..128 {
        let copy = t.path(&format!("copy{i}.obj"));
        std::fs::copy(&good, &copy).unwrap();
        members.push(copy);
    }
    let members: Vec<_> = members.iter().map(PathBuf::as_path).collect();
    let library = t.llvm_ar("prefetch.lib", &members);
    // Corrupt only the first regular member after the valid linker indexes
    // were written. Its symbol-table offset is now outside the member body.
    let mut bytes = std::fs::read(&library).unwrap();
    let mut at = 8;
    loop {
        let header = &bytes[at..at + 60];
        let name = std::str::from_utf8(&header[..16]).unwrap().trim();
        let size: usize = std::str::from_utf8(&header[48..58])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if name == "bad.obj/" || name == "bad.obj" {
            bytes[at + 60 + 8..at + 60 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
            break;
        }
        at += 60 + size + (size & 1);
        assert!(at + 60 <= bytes.len(), "missing bad.obj member");
    }
    std::fs::write(&library, bytes).unwrap();
    for threads in [1, 4] {
        for selected in [false, true] {
            let mut command = Command::new(bald_executable());
            command
                .env("RAYON_NUM_THREADS", threads.to_string())
                .args(["--no-fork", "/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
                .arg(format!("/OUT:{}", t.path("prefetch.exe").display()))
                .args([&root, &library]);
            if selected {
                command.arg("/INCLUDE:bad");
            }
            let result = command.output().unwrap();
            let error = stderr(&result);
            assert_eq!(result.status.success(), !selected, "{error}");
            if selected {
                assert!(error.contains("symbol table is out of bounds"));
            }
        }
    }
}

/// lld-link pulls no archive member for a name an object already gives a
/// weak alias, even when another object references it strongly: the alias
/// resolves it. Only an archive and a strong reference that both precede the
/// first alias on the command line still bring the member in.
#[test]
fn a_weak_alias_keeps_archive_definitions_out_unless_queued_first() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let weak = t.cc(
        "weak_alias.s",
        ".text\n.globl fallback\nfallback:\n movl $1, %eax\n ret\n.weak chosen\nchosen = fallback\n",
    );
    let user = t.cc(
        "weak_user.s",
        ".text\n.globl entry\nentry:\n call chosen\n ret\n",
    );
    let strong = t.cc(
        "weak_strong.s",
        ".text\n.globl chosen\nchosen:\n movl $0x5a5a5a5a, %eax\n ret\n",
    );
    let library = t.llvm_lib("weak_strong.lib", &[&strong]);
    let marker = 0x5a5a5a5au32.to_le_bytes();
    let (weak, user, library) = (weak.as_path(), user.as_path(), library.as_path());
    for (order, pulled) in [
        ([user, weak, library], false),
        ([weak, user, library], false),
        ([library, user, weak], true),
        ([user, library, weak], true),
    ] {
        // The lld-link driver only: GNU ld pulls the member (see
        // pe_mingw_gnu's `weak_externals_do_not_keep_archive_members_out`).
        let image = t.path("weak_alias.exe");
        run(Command::new(bald_executable())
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args(order));
        let mut images = vec![image];
        images.push(t.link_lld("weak_alias_lld.exe", "entry", &order));
        for image in images {
            assert_eq!(
                contains_bytes(&pe_section_bytes(&image, b".text"), &marker),
                pulled,
                "{} with inputs {order:?}",
                image.display()
            );
        }
    }
}

/// lld-link walks a library's symbol table when it reads it (name-sorted in
/// an llvm-lib library) and queues every still-undefined name's member in that
/// order, so the first member's `selectany` copy wins whatever order the
/// object references the names in. A GNU-format archive is walked in index
/// order.
#[test]
fn archive_members_load_in_symbol_table_order() {
    if !tools() || !has("llvm-lib") || !has("llvm-ar") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let member = |name: &str, value: u32, function: &str| {
        t.cc(
            name,
            &format!(
                "__declspec(selectany) int shared_val = {value:#x};\n\
                 int {function}(void) {{ return shared_val; }}\n"
            ),
        )
    };
    let a = member("sel_a.c", 0x1111_1111, "fa");
    let b = member("sel_b.c", 0x2222_2222, "fb");
    let main = t.cc(
        "sel_main.c",
        "int fb(void); int fa(void); extern int shared_val;\n\
         int entry(void) { return fb() + fa() + shared_val; }\n",
    );
    let sorted = t.llvm_lib("sel.lib", &[&b, &a]);
    let indexed = t.llvm_ar("libsel.a", &[&b, &a]);
    for (library, winner) in [(&sorted, 0x1111_1111u32), (&indexed, 0x2222_2222)] {
        for mingw in [false, true] {
            let inputs = [main.as_path(), library.as_path()];
            let image = t.path("sel.exe");
            run(Command::new(bald_executable())
                .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
                .args(mingw.then_some("-lldmingw"))
                .arg(format!("/out:{}", image.display()))
                .args(inputs));
            let reference = t.path("sel_lld.exe");
            run(lld_link("entry", &reference)
                .args(mingw.then_some("-lldmingw"))
                .args(inputs));
            for image in [image, reference] {
                let data = pe_section_bytes(&image, b".data");
                assert!(
                    contains_bytes(&data, &winner.to_le_bytes()),
                    "{} with {} (mingw {mingw})",
                    image.display(),
                    library.display()
                );
            }
        }
    }
}

/// A name still undefined when its library is read pulls the member even
/// though an object after the library defines it: a `selectany` copy there
/// leaves the member's other contents in, and a plain one is a duplicate.
#[test]
fn a_later_definition_does_not_cancel_a_queued_member() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let main = t.cc(
        "late_main.c",
        "extern int s_ma; int entry(void) { return s_ma; }\n",
    );
    let member = t.cc(
        "late_ma.c",
        "__declspec(selectany) int s_ma = 1; int ma_marker = 0x5a5a5a5a;\n",
    );
    let library = t.llvm_lib("late.lib", &[&member]);
    let comdat = t.cc("late_z.c", "__declspec(selectany) int s_ma = 7;\n");
    let plain = t.cc("late_zp.c", "int s_ma = 7;\n");
    let link = |command: &mut Command, later: &Path, image: &Path| {
        command
            .arg(format!("/out:{}", image.display()))
            .args([main.as_path(), library.as_path(), later])
            .output()
            .unwrap()
    };
    let bald = || {
        let mut command = Command::new(bald_executable());
        command.args(["/entry:entry", "/subsystem:console", "/nodefaultlib"]);
        command
    };
    let image = t.path("late.exe");
    let reference = t.path("late_lld.exe");
    assert!(link(&mut bald(), &comdat, &image).status.success());
    let lld = link(&mut lld_link("entry", &reference), &comdat, &reference);
    assert!(lld.status.success(), "{}", stderr(&lld));
    for image in [&image, &reference] {
        let data = pe_section_bytes(image, b".data");
        assert!(
            contains_bytes(&data, &0x5a5a_5a5au32.to_le_bytes()),
            "{}",
            image.display()
        );
    }
    let ours = link(&mut bald(), &plain, &image);
    let lld = link(&mut lld_link("entry", &reference), &plain, &reference);
    assert!(!lld.status.success() && stderr(&lld).contains("duplicate symbol"));
    assert!(!ours.status.success(), "a plain later definition links");
    assert!(
        stderr(&ours).contains("duplicate symbol"),
        "{}",
        stderr(&ours)
    );
}
