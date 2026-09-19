//! Windows PE/COFF archive and COMDAT tests.

use bald_test_support_pe::pe::*;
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
        let library = t.path(&format!("{name}.lib"));
        let output = Command::new("llvm-ar")
            .arg("rcs")
            .arg(&library)
            .arg(object)
            .output()
            .unwrap();
        assert!(output.status.success());
        library
    };
    let fallback_marker = 0x1839_5abc_de76_102fu64.to_le_bytes();
    let primary_marker = 0x9712_38ef_ab64_50cdu64.to_le_bytes();
    let fallback = archive(
        "fallback",
        "volatile unsigned long long fallback_marker = 0x18395abcde76102fULL; int fallback(void) { return fallback_marker ? 7 : 0; }",
    );
    let _unused = archive(
        "unused",
        "#pragma comment(lib, \"missing_dormant_library\")\nint unused(void) { return 1; }",
    );
    let _primary = archive(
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
        for is_bald in [true, false] {
            let image = t.path("result.exe");
            let mut command = Command::new(if is_bald {
                bald_test_support_base::bald_executable()
            } else {
                PathBuf::from("lld-link")
            });
            command
                .env("LIB", "")
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF"])
                .arg(format!("/LIBPATH:{}", t.dir.path().display()))
                .arg(format!("/OUT:{}", image.display()))
                .arg(&object)
                .arg(&fallback);
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let bytes = std::fs::read(&image).unwrap();
            assert_eq!(bytes.windows(8).any(|b| b == primary_marker), with_primary);
            assert_eq!(
                bytes.windows(8).any(|b| b == fallback_marker),
                !with_primary
            );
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
        let library = t.path(&format!("{name}.lib"));
        assert!(
            Command::new("llvm-ar")
                .arg("rcs")
                .arg(&library)
                .arg(object)
                .status()
                .unwrap()
                .success()
        );
        library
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
    let mut outcomes = Vec::new();
    for calls in ["carrier() + primary()", "primary() + carrier()"] {
        let root = t.cc("root.c", &format!(
            "#pragma comment(lib, \"late\")\nint carrier(void); int primary(void); int entry(void) {{ return {calls}; }}"
        ));
        let mut success = None;
        for explicit in [true, false] {
            let mut command = Command::new(bald_test_support_base::bald_executable());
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
            let log = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() {
                assert!(
                    log.contains("duplicate") && log.contains("primary"),
                    "{log}"
                );
            }
            if let Some(previous) = success {
                assert_eq!(output.status.success(), previous, "{calls}: {log}");
            }
            success = Some(output.status.success());
        }
        outcomes.push(success.unwrap());
    }
    // Exercise both the early miss and the definition-before-reference order.
    assert!(
        outcomes.contains(&true) && outcomes.contains(&false),
        "{outcomes:?}"
    );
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
    let _late = t.cc("late.c", "int entry(void) { return 7; }");
    let unused = t.cc("unused.c", "int unused(void) { return 0; }");
    let library = t.path("unused.lib");
    assert!(
        Command::new("llvm-ar")
            .arg("rcs")
            .arg(&library)
            .arg(unused)
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new(bald_test_support_base::bald_executable())
        .env("LIB", "")
        .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
        .arg(format!("/LIBPATH:{}", t.dir.path().display()))
        .arg(format!("/OUT:{}", t.path("result.exe").display()))
        .arg(root)
        .arg(library)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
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
    let libraries = [t.path("first.lib"), t.path("second.lib")];
    for (library, object) in libraries.iter().zip([&first, &second]) {
        assert!(
            Command::new("llvm-ar")
                .arg("rcs")
                .arg(library)
                .arg(object)
                .status()
                .unwrap()
                .success()
        );
    }
    let image = t.path("repeat.exe");
    let pdb = t.path("repeat.pdb");
    let mut reference = None;
    for order in [vec![0, 1], vec![0, 0, 1, 0, 1, 0]] {
        let output = Command::new(bald_test_support_base::bald_executable())
            .args([
                "/ENTRY:entry",
                "/SUBSYSTEM:CONSOLE",
                "/NODEFAULTLIB",
                "/DEBUG:FULL",
            ])
            .arg(format!("/OUT:{}", image.display()))
            .arg(format!("/PDB:{}", pdb.display()))
            .arg(&main)
            .args(order.into_iter().map(|i| &libraries[i]))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = (std::fs::read(&image).unwrap(), std::fs::read(&pdb).unwrap());
        if let Some(reference) = &reference {
            assert_eq!(&bytes, reference);
        } else {
            reference = Some(bytes);
        }
        if let Some(mut command) = pe_command(&image) {
            assert_eq!(command.status().unwrap().code(), Some(42));
        }
    }
    // Loading bytes once must not silently erase repeated eager objects.
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB"])
        .arg(format!("/OUT:{}", t.path("duplicate.exe").display()))
        .args([&main, &main, &libraries[0]])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate"));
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
    let library = t.path("private/python311.lib");
    let result = Command::new("llvm-ar")
        .arg("rcs")
        .arg(&library)
        .arg(&implementation)
        .output()
        .unwrap();
    assert!(result.status.success());
    for linker in [
        bald_test_support_base::bald_executable(),
        PathBuf::from("lld-link"),
    ] {
        let image = t.path("default.exe");
        let result = Command::new(linker)
            .env("LIB", "")
            .current_dir(t.dir.path())
            .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE"])
            .arg(format!("/OUT:{}", image.display()))
            .arg(&main)
            .arg(&library)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        if cfg!(windows) {
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
        }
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
    let library = t.path("big.lib");
    let result = Command::new("llvm-ar")
        .arg("rcs")
        .arg(&library)
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for input in [&obj, &library] {
        for linker in [
            bald_test_support_base::bald_executable(),
            PathBuf::from("lld-link"),
        ] {
            let image = t.path("big.exe");
            let result = Command::new(linker)
                .args(["/ENTRY:entry", "/SUBSYSTEM:CONSOLE", "/OPT:REF,ICF"])
                .arg(format!("/OUT:{}", image.display()))
                .arg(input)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let (_, data) = pe_section(&image, b".rdata");
            assert!(data.windows(4).any(|v| v == 42u32.to_le_bytes()));
            if cfg!(windows) {
                assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            }
        }
    }
}

/// The exception directory (`.pdata`) must be registered in the PE header and
/// sorted by function start address, or SEH / C++ unwinding can't find a
/// function's unwind info. Verified against lld-link.
#[test]
fn exception_directory_is_registered_and_sorted() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    // Several functions that each get a RUNTIME_FUNCTION (a frame that spills).
    let o = t.cc(
        "u.c",
        r#"
int g(int);
int a(int x){ int s=0; for(int i=0;i<x;i++) s+=g(i); return s; }
int b(int x){ int s=1; for(int i=0;i<x;i++) s*=g(i)+1; return s; }
int g(int x){ volatile int t[8]; for(int i=0;i<8;i++) t[i]=x+i; return t[x&7]; }
int mainCRTStartup(void){ return a(3) + b(2); }
"#,
    );
    let bald = t.link_bald("u.exe", "mainCRTStartup", &[&o]);

    let starts = |exe: &Path| -> Vec<u64> {
        let out = Command::new("llvm-readobj")
            .args(["--unwind"])
            .arg(exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().strip_prefix("StartAddress:"))
            .filter_map(|v| {
                u64::from_str_radix(
                    v.trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .trim_start_matches("0x"),
                    16,
                )
                .ok()
            })
            .collect()
    };
    let dir = |exe: &Path| -> String {
        let out = Command::new("llvm-readobj")
            .arg("--file-headers")
            .arg(exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.contains("ExceptionTableSize:"))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let s = starts(&bald);
    assert!(
        s.len() >= 3,
        "expected several RUNTIME_FUNCTIONs, got {}",
        s.len()
    );
    assert!(
        s.windows(2).all(|w| w[0] <= w[1]),
        ".pdata not sorted by start address: {s:?}"
    );
    assert!(
        !dir(&bald).ends_with("0x0"),
        "exception directory not registered"
    );

    // lld-link agrees on the table size.
    let lld = t.path("u_lld.exe");
    let out = Command::new("lld-link")
        .arg("/entry:mainCRTStartup")
        .arg("/subsystem:console")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        dir(&bald),
        dir(&lld),
        "exception table size differs from lld"
    );
}

/// A static library (`.lib` of regular COFF members) is extracted lazily: only
/// members that define a referenced symbol are pulled in. An unused member's
/// code must not appear in the image.
#[test]
fn static_archive_members_are_pulled_lazily() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let used = t.cc("used.c", "int lib_used(int x){ return x*100; }\n");
    let unused = t.cc("unused.c", "int lib_unused(int x){ return x+999; }\n");
    let lib = t.path("mylib.lib");
    let out = Command::new("llvm-lib")
        .arg(format!("/out:{}", lib.display()))
        .arg(&used)
        .arg(&unused)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let m = t.cc(
        "m.c",
        "extern int lib_used(int); int mainCRTStartup(void){ return lib_used(3); }\n",
    );
    let bald = t.link_bald("m.exe", "mainCRTStartup", &[&m, &lib]);

    // Same .text size as lld — proving only the referenced member was pulled
    // (pulling the unused one too would enlarge .text).
    let tsize = |exe: &Path| -> u64 {
        let s = Command::new("llvm-readobj")
            .args(["--sections"])
            .arg(exe)
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&s.stdout);
        let mut in_text = false;
        for l in s.lines() {
            let tl = l.trim();
            if let Some(v) = tl.strip_prefix("Name:") {
                in_text = v.trim().starts_with(".text");
            } else if in_text && let Some(v) = tl.strip_prefix("VirtualSize:") {
                return u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
            }
        }
        0
    };
    let lld = t.path("m_lld.exe");
    let out = Command::new("lld-link")
        .arg("/entry:mainCRTStartup")
        .arg("/subsystem:console")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .arg(&m)
        .arg(&lib)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        tsize(&bald),
        tsize(&lld),
        ".text size differs — wrong archive members pulled"
    );
}

/// `/INCLUDE:symbol` in `.drectve` is a real archive-reachability root even
/// when no relocation names the symbol. Directives discovered in a pulled
/// member can force another member, while unrelated members stay lazy.
#[test]
fn include_directives_force_transitive_archive_members() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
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
    let library = t.path("registrations.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .args([&first, &second, &unused])
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );

    let bald = t.link_bald(
        "include.exe",
        "mainCRTStartup",
        &[root.as_path(), library.as_path()],
    );
    let lld = t.path("include_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let first_marker = 0x1357_9bdf_2468_ace0u64.to_le_bytes();
    let second_marker = 0x0f1e_2d3c_4b5a_6978u64.to_le_bytes();
    let unused_marker = 0x8877_6655_4433_2211u64.to_le_bytes();
    for image in [&bald, &lld] {
        let bytes = std::fs::read(image).unwrap();
        assert!(
            bytes.windows(8).any(|window| window == first_marker),
            "{} did not pull the directly forced member",
            image.display()
        );
        assert!(
            bytes.windows(8).any(|window| window == second_marker),
            "{} did not pull the transitively forced member",
            image.display()
        );
        assert!(
            !bytes.windows(8).any(|window| window == unused_marker),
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
    let bald_missing = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "missing_entry", "-o"])
        .arg(t.path("include_missing.exe"))
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!bald_missing.status.success());
    assert!(
        String::from_utf8_lossy(&bald_missing.stderr)
            .contains("undefined symbol `missing_registration` forced by /INCLUDE"),
        "{}",
        String::from_utf8_lossy(&bald_missing.stderr)
    );

    let lld_missing = Command::new("lld-link")
        .args([
            "/entry:missing_entry",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!(
            "/out:{}",
            t.path("include_missing_lld.exe").display()
        ))
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!lld_missing.status.success());
}

/// A forced symbol may be supplied by an import library rather than a regular
/// object member. Even without a relocation, `/INCLUDE` must keep the import
/// descriptor and IAT entry live.
#[test]
fn include_directive_keeps_an_unreferenced_import() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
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
    let bald = t.link_bald(
        "forced_import.exe",
        "mainCRTStartup",
        &[root.as_path(), library.as_path()],
    );
    let lld = t.path("forced_import_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    for image in [&bald, &lld] {
        let imports = Command::new("llvm-readobj")
            .arg("--coff-imports")
            .arg(image)
            .output()
            .unwrap();
        let imports = String::from_utf8_lossy(&imports.stdout);
        assert!(
            imports.contains("ForcedImport"),
            "{} omitted the forced import:\n{imports}",
            image.display()
        );
    }
}

/// The entry point is itself a link root. It may live entirely in a static
/// library, with no eager object referring to it.
#[test]
fn archive_entry_symbol_is_pulled_without_an_eager_reference() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let entry = t.cc(
        "entry.c",
        "int mainCRTStartup(void){ volatile int value = 42; return value; }\n",
    );
    let lib = t.path("entry.lib");
    let out = Command::new("llvm-lib")
        .arg(format!("/out:{}", lib.display()))
        .arg(&entry)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bald = t.link_bald("entry.exe", "mainCRTStartup", &[&lib]);
    let lld = t.path("entry_lld.exe");
    let out = Command::new("lld-link")
        .arg("/entry:mainCRTStartup")
        .arg("/subsystem:console")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .arg(&lib)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(header_field(&bald, "AddressOfEntryPoint"), "0x0");
    assert_eq!(
        header_field(&bald, "AddressOfEntryPoint"),
        header_field(&lld, "AddressOfEntryPoint"),
        "entry member placement differs from lld"
    );
}

/// Two objects that both pull in the same inline function each carry it as a
/// COMDAT section. bald must keep exactly one copy (and drop its associated
/// .pdata/.xdata), so the link succeeds and .text matches lld-link's.
#[test]
fn comdat_sections_are_deduplicated() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("inl.h"), "inline int si(int x){ return x*x + 1; }\n").unwrap();
    let mk = |name: &str, src: &str| -> PathBuf {
        std::fs::write(t.path(name), src).unwrap();
        let o = t.path(name).with_extension("obj");
        let out = Command::new("clang")
            .args(["--target=x86_64-pc-windows-msvc", "-O0", "-c"])
            .arg(t.path(name))
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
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
    let lld = t.path("cd_lld.exe");
    let out = Command::new("lld-link")
        .arg("/entry:mainCRTStartup")
        .arg("/subsystem:console")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .arg(&o1)
        .arg(&o2)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The deduplicated .text must be the same size and same bytes as lld's
    // (trap-padded, single copy of the inline function).
    let text = |exe: &Path| -> Vec<u8> {
        let secs = Command::new("llvm-readobj")
            .args(["--sections"])
            .arg(exe)
            .output()
            .unwrap();
        let secs = String::from_utf8_lossy(&secs.stdout);
        let mut name = String::new();
        let (mut rva, mut off, mut sz) = (0u64, 0u64, 0u64);
        for l in secs.lines() {
            let tl = l.trim();
            if let Some(v) = tl.strip_prefix("Name:") {
                name = v.trim().split(' ').next().unwrap().to_string();
            } else if let Some(v) = tl.strip_prefix("VirtualAddress:") {
                if name == ".text" {
                    rva = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
                }
            } else if let Some(v) = tl.strip_prefix("PointerToRawData:") {
                if name == ".text" {
                    off = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
                }
            } else if let Some(v) = tl.strip_prefix("VirtualSize:")
                && name == ".text"
                && rva != 0
            {
                sz = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap();
            }
        }
        let file = std::fs::read(exe).unwrap();
        file[off as usize..(off + sz) as usize].to_vec()
    };
    assert_eq!(
        text(&bald),
        text(&lld),
        ".text differs from lld after COMDAT dedup"
    );
}

/// Exercise every selectable COFF COMDAT mode with hand-written assembly so
/// the exact selection metadata is under the test's control. bald and LLD
/// must agree on both accepted and rejected pairs.
#[test]
fn comdat_selection_constraints_match_lld() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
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
        let bald = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-e", "entry", "-o"])
            .arg(t.path(&format!("{name}-bald.exe")))
            .args([&entry, &first, &second])
            .output()
            .unwrap();
        let lld = Command::new("lld-link")
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!(
                "/out:{}",
                t.path(&format!("{name}-lld.exe")).display()
            ))
            .args([&entry, &first, &second])
            .output()
            .unwrap();
        assert_eq!(
            bald.status.success(),
            should_succeed,
            "bald {name}: {}",
            String::from_utf8_lossy(&bald.stderr)
        );
        assert_eq!(
            lld.status.success(),
            should_succeed,
            "lld-link {name}: {}",
            String::from_utf8_lossy(&lld.stderr)
        );
    }
}

/// LARGEST cannot be implemented as first-wins: a later, bigger leader must
/// replace the earlier candidate, and its associative sections must replace
/// the earlier candidate's associates as a unit.
#[test]
fn largest_comdat_and_associates_are_order_independent() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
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
        let bald = t.link_bald(&format!("{name}-bald.exe"), "entry", &inputs);
        let image = std::fs::read(&bald).unwrap();
        assert!(image.windows(4).any(|bytes| bytes == winner), "{name}");
        assert!(!image.windows(4).any(|bytes| bytes == loser), "{name}");

        let lld = t.path(&format!("{name}-lld.exe"));
        let output = Command::new("lld-link")
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", lld.display()))
            .args(inputs)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reference = std::fs::read(&lld).unwrap();
        assert!(reference.windows(4).any(|bytes| bytes == winner), "{name}");
        assert!(!reference.windows(4).any(|bytes| bytes == loser), "{name}");

        if let Some(mut command) = pe_command(&bald) {
            let status = command.status().unwrap();
            assert_eq!(status.code(), Some(42), "{name}");
        }
    }
}

/// Import-free images must not advertise a one-entry table consisting only of
/// its null terminator or retain a synthetic writable `.idata` section.
#[test]
fn import_free_images_omit_import_sections_and_directories() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools or lld-link unavailable");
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
        let linked = Command::new("lld-link")
            .arg(format!("/machine:{machine}"))
            .args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", lld.display()))
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            linked.status.success(),
            "lld-link {tag}: {}",
            String::from_utf8_lossy(&linked.stderr)
        );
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
        let u32_at =
            |bytes: &[u8], at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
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
        let sections = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
        for section in 0..sections {
            let at = 20 + section * 40;
            let reloc = u32_at(&bytes, at + 24);
            let count = u16::from_le_bytes(bytes[at + 32..at + 34].try_into().unwrap()) as usize;
            for slot in 0..count {
                let at = reloc + slot * 10 + 4;
                let old = u32_at(&bytes, at);
                let new = if old == leader {
                    u32_at(&bytes, 12) - 1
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
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "/OPT:REF,ICF", "/ENTRY:mainCRTStartup"])
        .arg(format!("/OUT:{}", output.display()))
        .args(&objects)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    if let Some(mut command) = pe_command(&output) {
        assert_eq!(command.status().unwrap().code(), Some(42));
    }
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
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
            cmd.args(["--no-fork", "/ENTRY:mainCRTStartup"])
                .arg(format!("/OUT:{}", output.display()))
                .args([a, b, &main]);
            if gc {
                cmd.arg("/OPT:REF,ICF");
            }
            let linked = cmd.output().unwrap();
            assert!(
                linked.status.success(),
                "{}",
                String::from_utf8_lossy(&linked.stderr)
            );
            let (_, bytes) = pe_section(&output, b".xdata");
            assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), expected);
            if let Some(mut command) = pe_command(&output) {
                assert_eq!(command.status().unwrap().code(), Some(42));
            }
        }
    }
}

/// SQLite's shell defines wmain. The inferred CRT entry must pull the wide
/// startup member, including when the application entry is itself lazy.
#[test]
fn infer_wide_crt_startup_before_archive_extraction() {
    if !tools() || Command::new("llvm-lib").arg("--version").output().is_err() {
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
            let library = t.path("startup.lib");
            let mut command = Command::new("llvm-lib");
            command
                .arg(format!("/out:{}", library.display()))
                .args([&wide, &narrow]);
            if lazy {
                command.arg(&app);
            }
            assert!(command.output().unwrap().status.success());
            let output = t.path("wide.exe");
            let mut command = Command::new(bald_test_support_base::bald_executable());
            command
                .args(["/nodefaultlib", "/opt:ref"])
                .arg(format!("/subsystem:{subsystem}"))
                .arg(format!("/out:{}", output.display()))
                .arg(&library);
            if !lazy {
                command.arg(&app);
            }
            let result = command.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_ne!(header_field(&output, "AddressOfEntryPoint"), "0x0");
            // An explicit entry remains authoritative even with a wide main.
            let custom = t.cc("custom.c", "int custom(void) { return 7; }");
            let explicit = command.arg("/entry:custom").arg(custom).output().unwrap();
            assert!(
                explicit.status.success(),
                "{}",
                String::from_utf8_lossy(&explicit.stderr)
            );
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
        let result = Command::new(bald_test_support_base::bald_executable())
            .env("RAYON_NUM_THREADS", threads.to_string())
            .args([
                "--no-fork",
                "/ENTRY:mainCRTStartup",
                "/OPT:REF,NOICF",
                "/TIMESTAMP:0",
            ])
            .arg(format!("/OUT:{}", output.display()))
            .args([&object, &duplicate])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let (_, text) = pe_section(&output, b".text");
        // 9000 live nine-byte nodes (branch and shared target), plus the entry. Section file padding
        // is below a file-alignment unit and cannot hide another whole cycle.
        assert!((81005..81517).contains(&text.len()), "{}", text.len());
        images.push(std::fs::read(output).unwrap());
    }
    assert_eq!(images[0], images[1]);
}

#[test]
fn archive_prefetch_ignores_unused_malformed_members_but_rejects_selected_ones() {
    if !tools() || Command::new("llvm-ar").arg("--version").output().is_err() {
        return;
    }
    let t = P::new();
    let good = t.cc("good.c", "int good(void){return 42;}");
    let bad = t.cc("bad.c", "int bad(void){return 13;}");
    let root = t.cc("root.c", "int good(void); int entry(void){return good();}");
    let library = t.path("prefetch.lib");
    let mut command = Command::new("llvm-ar");
    command.arg("rcs").arg(&library).arg(&bad);
    for i in 0..128 {
        let copy = t.path(&format!("copy{i}.obj"));
        std::fs::copy(&good, &copy).unwrap();
        command.arg(copy);
    }
    assert!(command.status().unwrap().success());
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
            let mut command = Command::new(bald_test_support_base::bald_executable());
            command
                .env("RAYON_NUM_THREADS", threads.to_string())
                .args(["--no-fork", "/ENTRY:entry"])
                .arg(format!("/OUT:{}", t.path("prefetch.exe").display()))
                .args([&root, &library]);
            if selected {
                command.arg("/INCLUDE:bad");
            }
            let result = command.output().unwrap();
            assert_eq!(
                result.status.success(),
                !selected,
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            if selected {
                assert!(
                    String::from_utf8_lossy(&result.stderr)
                        .contains("symbol table is out of bounds")
                );
            }
        }
    }
}
