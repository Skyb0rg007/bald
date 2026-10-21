//! Windows PE/COFF export tests.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assert_runs_42, bald_as_lld_link, contains_bytes, has, header_field, hex, read_at_rva,
    readobj, run, run_err, tools,
};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn reference_import_libraries<T>(
    t: &P,
    stem: &str,
    object: &Path,
    definition: &Path,
    inspect: impl Fn(&Path) -> T,
) -> Vec<T> {
    [
        ("bald", bald_as_lld_link(t.dir.path())),
        ("lld", reference_lld(Flavor::LldLink)),
    ]
    .into_iter()
    .map(|(tag, mut linker)| {
        let implib = t.path(&format!("{stem}_{tag}.lib"));
        run(linker
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(format!("/def:{}", definition.display()))
            .arg(format!(
                "/out:{}",
                t.path(&format!("{stem}_{tag}.dll")).display()
            ))
            .arg(format!("/implib:{}", implib.display()))
            .arg(object));
        inspect(&implib)
    })
    .collect()
}

/// `bald --no-fork --dll -o <dll>`, ready for flags and inputs.
fn bald_dll(dll: &Path) -> Command {
    let mut command = Command::new(bald_executable());
    command.args(["--no-fork", "--dll", "-o"]).arg(dll);
    command
}

/// Bald run as lld-link with [`lld_dll`]'s options, ready for flags and
/// inputs.
fn bald_lld_dll(t: &P, dll: &Path) -> Command {
    let mut command = bald_as_lld_link(t.dir.path());
    command
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", dll.display()));
    command
}

/// `lld-link /dll /noentry /nodefaultlib /out:<dll>`, ready for flags and inputs.
fn lld_dll(dll: &Path) -> Command {
    let mut command = reference_lld(Flavor::LldLink);
    command
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", dll.display()));
    command
}

/// A local alias `public_answer` at ordinal 9 plus the `process_id` forwarder.
fn assert_answer_and_forwarder_exports(image: &Path) {
    let exports = readobj(&["--coff-exports"], image);
    assert!(exports.contains("Ordinal: 9"), "{exports}");
    assert!(exports.contains("Name: public_answer"), "{exports}");
    assert!(exports.contains("Name: process_id"), "{exports}");
    assert!(
        exports.contains("ForwardedTo: KERNEL32.GetCurrentProcessId"),
        "{exports}"
    );
}

/// Link `<stem>.c` against `implib` and kernel32 and, when a PE runner exists,
/// require exit status 42. Returns the client, or None without llvm-dlltool.
fn assert_client_exits_42(t: &P, stem: &str, source: &str, implib: &Path) -> Option<PathBuf> {
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return None;
    };
    let client = t.cc(&format!("{stem}.c"), source);
    let exe = t.link_bald(
        &format!("{stem}.exe"),
        "mainCRTStartup",
        &[&client, implib, &kernel32],
    );
    assert_runs_42(&exe);
    Some(exe)
}

/// Each short import member of `implib` as `symbol hint`.
fn short_import_hints(implib: &Path) -> Vec<String> {
    let bytes = fs::read(implib).unwrap();
    let mut members: Vec<String> = (0..bytes.len().saturating_sub(20))
        .filter(|&at| bytes[at..at + 6] == [0, 0, 0xff, 0xff, 0, 0])
        .map(|at| {
            let hint = u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]);
            let name = &bytes[at + 20..];
            let end = name.iter().position(|&b| b == 0).unwrap();
            format!("{} {hint}", String::from_utf8_lossy(&name[..end]))
        })
        .collect();
    members.sort();
    members
}

/// Each short import member of `implib` as `symbol type`, with each
/// archive index entry.
fn short_import_types(implib: &Path) -> (Vec<String>, String) {
    let bytes = fs::read(implib).unwrap();
    let mut members: Vec<String> = (0..bytes.len().saturating_sub(20))
        .filter(|&at| bytes[at..at + 6] == [0, 0, 0xff, 0xff, 0, 0])
        .map(|at| {
            let kind = u16::from_le_bytes([bytes[at + 18], bytes[at + 19]]) & 3;
            let name = &bytes[at + 20..];
            let end = name.iter().position(|&b| b == 0).unwrap();
            format!("{} {kind}", String::from_utf8_lossy(&name[..end]))
        })
        .collect();
    members.sort();
    let index = run(Command::new("llvm-nm").arg("--print-armap").arg(implib));
    let mut entries: Vec<&str> = index
        .lines()
        .filter_map(|line| line.split_once(" in "))
        .map(|(name, _)| name)
        .filter(|name| !name.contains("IMPORT_DESCRIPTOR") && !name.ends_with("NULL_THUNK_DATA"))
        .collect();
    entries.sort_unstable();
    (members, entries.join(" "))
}

/// `.def` CONSTANT as each reference reads it: lld-link 23 makes the
/// import member IMPORT_OBJECT_CONST (type 2, even with DATA) offering the
/// bare name and `__imp_`; GNU ld (either case) changes nothing. GNU ld
/// also takes and ignores `DESCRIPTION "text"`, which lld-link 23
/// rejects. Bald refused both as unsupported.
#[test]
fn definition_constant_and_description_match_the_references() {
    if !tools() || !has("llvm-nm") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "constant.c",
        "int value = 1;\nint get(void){ return 2; }\nint both = 3;\n",
    );
    let definition = t.path("constant.def");
    fs::write(
        &definition,
        "LIBRARY constant\nEXPORTS\n value CONSTANT\n get @5\n both CONSTANT DATA\n",
    )
    .unwrap();
    let libraries =
        reference_import_libraries(&t, "constant", &object, &definition, short_import_types);
    assert_eq!(libraries[0].0, ["both 2", "get 0", "value 2"]);
    assert_eq!(libraries[0], libraries[1]);
    // lld-link 23 has no DESCRIPTION; GNU ld ignores it.
    let described = t.path("described.def");
    fs::write(
        &described,
        "LIBRARY described\nDESCRIPTION \"a library\"\nEXPORTS\n get constant\n",
    )
    .unwrap();
    let lld = reference_lld(Flavor::LldLink)
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/def:{}", described.display()))
        .arg(format!("/out:{}", t.path("described_lld.dll").display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(!lld.status.success());
    let bald = bald_lld_dll(&t, &t.path("described_bald.dll"))
        .arg(format!("/def:{}", described.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(!bald.status.success());
    let gnu = t.path("described.dll");
    let gnu_implib = t.path("described_gnu.lib");
    run(bald_dll(&gnu)
        .arg("--out-implib")
        .arg(&gnu_implib)
        .arg(&described)
        .arg(&object));
    assert_eq!(export_table(&gnu), ["get@1"]);
    assert_eq!(short_import_types(&gnu_implib).0, ["get 0"]);
    if has("x86_64-w64-mingw32-ld") {
        let ld = t.path("described_ld.dll");
        run(Command::new("x86_64-w64-mingw32-ld")
            .args(["-m", "i386pep", "--shared", "-o"])
            .arg(&ld)
            .args([&described, &object]));
        assert_eq!(export_table(&ld), ["get@1"]);
    }
}

/// GNU ld's `--exclude-all-symbols` wins over `--export-all-symbols`,
/// whichever comes last: the DLL exports nothing.
#[test]
fn exclude_all_symbols_wins_over_export_all_symbols() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("exclude.c", "int get(void){ return 1; }\n");
    for flags in [
        ["--exclude-all-symbols", "--export-all-symbols"],
        ["--export-all-symbols", "--exclude-all-symbols"],
    ] {
        let dll = t.path("exclude.dll");
        run(bald_dll(&dll)
            .args(["-m", "i386pep", "-e", "get"])
            .args(flags)
            .arg(&object));
        assert!(export_table(&dll).is_empty(), "{flags:?}");
        if has("x86_64-w64-mingw32-ld") {
            let ld = t.path("exclude_ld.dll");
            run(Command::new("x86_64-w64-mingw32-ld")
                .args(["-m", "i386pep", "--shared", "-e", "get", "-o"])
                .arg(&ld)
                .args(flags)
                .arg(&object));
            assert!(export_table(&ld).is_empty(), "{flags:?}");
        }
    }
}

/// A client of an IMPORT_OBJECT_CONST member (`.def` CONSTANT) names it
/// bare: as in lld-link (and lld's MinGW mode, with no auto-import), the
/// bare name is the import's address slot, like `__imp_`.
#[test]
fn constant_imports_bind_their_bare_name_to_the_slot() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("constant.c", "int value = 42;\n");
    let definition = t.path("constant.def");
    fs::write(
        &definition,
        "LIBRARY constant.dll\nEXPORTS\n value CONSTANT\n",
    )
    .unwrap();
    let implib = t.path("constant.lib");
    run(reference_lld(Flavor::LldLink)
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/def:{}", definition.display()))
        .arg(format!("/out:{}", t.path("constant.dll").display()))
        .arg(format!("/implib:{}", implib.display()))
        .arg(&object));
    let client = t.cc(
        "client.c",
        "extern int value;\nint entry(void){ return value; }\n",
    );
    // `movl value(%rip), %eax`: the rel32 at .text+2 must reach the IAT.
    let reads_the_slot = |image: &Path| {
        let (rva, text) = bald_test_support_pe::pe::pe_section(image, b".text");
        let displacement = i32::from_le_bytes(text[2..6].try_into().unwrap());
        let target = (rva as i64 + 6 + displacement as i64) as u64;
        assert_eq!(
            target,
            hex(&header_field(image, "IATRVA")),
            "{}",
            image.display()
        );
    };
    let lld = t.path("lld.exe");
    run(reference_lld(Flavor::LldLink)
        .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", lld.display()))
        .args([&client, &implib]));
    reads_the_slot(&lld);
    let bald = t.path("bald.exe");
    run(bald_as_lld_link(t.dir.path())
        .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", bald.display()))
        .args([&client, &implib]));
    reads_the_slot(&bald);
    let gnu = t.path("gnu.exe");
    run(Command::new(bald_executable())
        .args(["--no-fork", "-m", "i386pep", "-e", "entry", "-o"])
        .arg(&gnu)
        .args([&client, &implib]));
    reads_the_slot(&gnu);
}

/// Bald imports a function export as code when its output section is
/// executable even without IMAGE_SCN_CNT_CODE: here a section flagged only
/// MEM_EXECUTE | MEM_READ. It took CNT_CODE alone as code and gave the
/// function a DATA member, so callers through the bare name could not link.
#[test]
fn executable_sections_without_cnt_code_export_code() {
    if !tools() || !has("llvm-mc") || !has("llvm-nm") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let source = t.path("xonly.s");
    fs::write(
        &source,
        ".section .xtext,\"xr\"\n.globl f\nf: movl $42, %eax\nret\n",
    )
    .unwrap();
    let object = t.path("xonly.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    // Clear IMAGE_SCN_CNT_CODE from `.xtext`, leaving MEM_EXECUTE.
    let mut bytes = fs::read(&object).unwrap();
    let sections = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    let optional = usize::from(u16::from_le_bytes([bytes[16], bytes[17]]));
    for index in 0..sections {
        let at = 20 + optional + 40 * index;
        if bytes[at..at + 8].starts_with(b".xtext") {
            let flags = u32::from_le_bytes(bytes[at + 36..at + 40].try_into().unwrap()) & !0x20;
            bytes[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        }
    }
    fs::write(&object, bytes).unwrap();
    let mut libraries = Vec::new();
    for (tag, mut linker) in [
        ("bald", bald_as_lld_link(t.dir.path())),
        ("lld", reference_lld(Flavor::LldLink)),
    ] {
        let implib = t.path(&format!("xonly_{tag}.lib"));
        run(linker
            .args(["/dll", "/noentry", "/nodefaultlib", "/export:f"])
            .arg(format!(
                "/out:{}",
                t.path(&format!("xonly_{tag}.dll")).display()
            ))
            .arg(format!("/implib:{}", implib.display()))
            .arg(&object));
        libraries.push(short_import_types(&implib));
    }
    assert_eq!(libraries[0].0, ["f 0"]);
    assert_eq!(libraries[0], libraries[1]);
}

/// lld-link 23 writes its import library before it numbers the exports:
/// a member's ordinal/hint field holds the ordinal the export named, or 0.
/// Bald wrote every export's assigned ordinal there.
#[test]
fn lld_link_import_hints_are_explicit_ordinals_or_zero() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "hints.c",
        "int a(void){ return 1; }\nint b(void){ return 2; }\nint c(void){ return 3; }\n",
    );
    let definition = t.path("hints.def");
    fs::write(
        &definition,
        "LIBRARY hints\nEXPORTS\n a\n b @7\n c @9 NONAME\n",
    )
    .unwrap();
    let hints = reference_import_libraries(&t, "hints", &object, &definition, short_import_hints);
    assert_eq!(hints[0], ["a 0", "b 7", "c 9"]);
    assert_eq!(hints[0], hints[1]);
}

/// `-shared` builds a DLL: bald reads the `/EXPORT:` directives that
/// `__declspec(dllexport)` puts in `.drectve` and synthesizes the export table
/// (names sorted, ordinals assigned, IMAGE_FILE_DLL set). Verified vs lld-link.
#[test]
fn dll_output_exports_declspec_symbols() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc(
        "d.c",
        r"
__declspec(dllexport) int add(int a,int b){ return a+b; }
__declspec(dllexport) int mul(int a,int b){ return a*b; }
__declspec(dllexport) int counter = 0;
int internal(int x){ return x; }
",
    );
    // bald DLL (no CRT, no entry).
    let dll = t.path("d.dll");
    run(Command::new(bald_executable())
        .args(["--no-fork", "-shared", "-o"])
        .arg(&dll)
        .arg(&o));

    let exports = |exe: &Path| -> Vec<String> {
        readobj(&["--coff-exports"], exe)
            .lines()
            .filter_map(|l| l.trim().strip_prefix("Name:").map(|s| s.trim().to_string()))
            .collect()
    };
    let e = exports(&dll);
    assert_eq!(
        e,
        vec!["add", "counter", "mul"],
        "unexpected/unsorted exports: {e:?}"
    );
    let hdr = readobj(&["--file-headers"], &dll);
    assert!(hdr.contains("IMAGE_FILE_DLL"), "DLL characteristic not set");
    assert!(
        !hdr.lines().any(|l| l.contains("ExportTableRVA: 0x0")),
        "export directory not set"
    );

    // lld-link exports the same names in the same order.
    let lld = t.path("d_lld.dll");
    run(lld_dll(&lld).arg(&o));
    assert_eq!(exports(&dll), exports(&lld), "exports differ from lld-link");
}

/// `/EXPORT:public=internal` gives a DLL consumer a stable public spelling
/// while the export address table points at a differently named COFF
/// definition. The alias must also survive into Bald's generated import
/// library so a second image can bind and call it through the Windows loader.
#[test]
fn dll_export_aliases_resolve_targets_and_feed_import_libraries() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "alias.c",
        "#pragma comment(linker, \"/export:answer=internal_answer\")\n\
         int internal_answer(void){ return 42; }\n",
    );
    let dll = t.path("alias.dll");
    let implib = t.path("alias.lib");
    run(bald_dll(&dll).arg("--out-implib").arg(&implib).arg(&object));
    let lld = t.path("alias-lld.dll");
    run(lld_dll(&lld).arg(&object));
    let exports = |image: &Path| readobj(&["--coff-exports"], image);
    let bald_exports = exports(&dll);
    let lld_exports = exports(&lld);
    assert!(bald_exports.contains("Name: answer"), "{bald_exports}");
    assert!(!bald_exports.contains("Name: internal_answer"));
    assert!(lld_exports.contains("Name: answer"), "{lld_exports}");

    if let Some(exe) = assert_client_exits_42(
        &t,
        "alias_client",
        "__declspec(dllimport) int answer(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(answer()); }\n",
        &implib,
    ) {
        let imports = readobj(&["--coff-imports"], &exe);
        assert!(
            imports.contains("alias.dll") && imports.contains("answer"),
            "{imports}"
        );
    }
}

/// Explicit export ordinals can leave holes in the EAT, while NONAME exports
/// deliberately have no name-table entry and must produce ordinal imports.
/// DATA and PRIVATE also affect generated side outputs without removing the
/// corresponding address from the DLL itself.
#[test]
fn explicit_export_ordinals_noname_and_private_match_lld() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "ordinal_exports.c",
        r#"
#pragma comment(linker, "/export:zeta")
#pragma comment(linker, "/export:ord_five,@5")
#pragma comment(linker, "/export:public_data=internal_data,@7,DATA")
#pragma comment(linker, "/export:hidden,@12,NONAME")
#pragma comment(linker, "/export:private_fn,@20,PRIVATE")
#pragma comment(linker, "/export:alpha")
int zeta(void){ return 1; }
int ord_five(void){ return 2; }
int alpha(void){ return 3; }
int hidden(void){ return 33; }
int private_fn(void){ return 4; }
int internal_data = 9;
"#,
    );
    let dll = t.path("ordinal_options.dll");
    let implib = t.path("ordinal_options.lib");
    let definition = t.path("ordinal_options.def");
    run(bald_lld_dll(&t, &dll)
        .arg(format!("/implib:{}", implib.display()))
        .arg("--output-def")
        .arg(&definition)
        .arg(&object));

    let lld = t.path("ordinal_options_lld.dll");
    let lld_implib = t.path("ordinal_options_lld.lib");
    run(lld_dll(&lld)
        .arg(format!("/implib:{}", lld_implib.display()))
        .arg(&object));

    let export_identity = |image: &Path| {
        readobj(&["--coff-exports"], image)
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("Ordinal:") || line.starts_with("Name:"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let bald_exports = export_identity(&dll);
    assert_eq!(bald_exports, export_identity(&lld));
    assert!(bald_exports.contains(&"Ordinal: 5".to_string()));
    assert!(bald_exports.contains(&"Ordinal: 12".to_string()));
    assert!(bald_exports.contains(&"Ordinal: 22".to_string()));
    assert!(!bald_exports.contains(&"Name: hidden".to_string()));
    assert!(bald_exports.contains(&"Name: private_fn".to_string()));

    let definition = std::fs::read_to_string(&definition).unwrap();
    assert!(definition.contains("hidden @12 NONAME"), "{definition}");
    assert!(definition.contains("public_data @7 DATA"), "{definition}");
    assert!(
        definition.contains("private_fn @20 PRIVATE"),
        "{definition}"
    );
    assert!(definition.contains("alpha @21"), "{definition}");
    assert!(definition.contains("zeta @22"), "{definition}");

    for library in [&implib, &lld_implib] {
        let imports = readobj(&["--coff-imports"], library);
        assert!(imports.contains("Name type: ordinal"), "{imports}");
        assert!(imports.contains("Symbol: hidden"), "{imports}");
        assert!(imports.contains("Type: data"), "{imports}");
        assert!(imports.contains("Export name: public_data"), "{imports}");
        assert!(!imports.contains("private_fn"), "{imports}");
    }

    assert_client_exits_42(
        &t,
        "ordinal_client",
        "__declspec(dllimport) int hidden(void);\n\
         __declspec(dllimport) extern int public_data;\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(hidden() + public_data); }\n",
        &implib,
    );
}

#[test]
fn invalid_export_requests_are_diagnosed() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (tag, source, expected) in [
        (
            "duplicate",
            "#pragma comment(linker, \"/export:a,@3\")\n\
             #pragma comment(linker, \"/export:b,@3\")\n\
             int a(void){return 1;} int b(void){return 2;}\n",
            "both request ordinal 3",
        ),
        (
            "zero",
            "#pragma comment(linker, \"/export:a,@0\")\n\
             int a(void){return 1;}\n",
            "ordinal must be from 1 through 65535",
        ),
        (
            "forwarder",
            "#pragma comment(linker, \"/export:a=KERNEL32.\")\n\
             int a(void){return 1;}\n",
            "forwarder has an empty module or symbol",
        ),
    ] {
        let object = t.cc(&format!("bad_export_{tag}.c"), source);
        let stderr = run_err(bald_dll(&t.path(&format!("bad_export_{tag}.dll"))).arg(&object));
        assert!(stderr.contains(expected), "{tag}: {stderr}");
    }
    // lld-link refuses NONAME without an ordinal; GNU ld numbers it.
    let object = t.cc(
        "bad_export_noname.c",
        "#pragma comment(linker, \"/export:a,NONAME\")\nint a(void){return 1;}\n",
    );
    let stderr = run_err(bald_lld_dll(&t, &t.path("bad_export_noname.dll")).arg(&object));
    assert!(
        stderr.contains("NONAME export requires an explicit ordinal"),
        "{stderr}"
    );
}

/// An EAT entry that points at a string inside the export directory is a PE
/// forwarder. No local definition exists: the Windows loader follows the
/// `DLL.symbol` destination, while consumers still import the public name from
/// this DLL and generated definition files preserve the forwarding contract.
#[test]
fn forwarded_exports_match_lld_and_bind_through_the_loader() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "forwarder.c",
        "#pragma comment(linker, \"/export:forwarded=KERNEL32.GetCurrentProcessId\")\n\
         int unrelated_definition(void){ return 1; }\n",
    );
    let dll = t.path("forwarder.dll");
    let implib = t.path("forwarder.lib");
    let definition = t.path("forwarder.def");
    run(bald_dll(&dll)
        .arg("--out-implib")
        .arg(&implib)
        .arg("--output-def")
        .arg(&definition)
        .arg(&object));
    let lld = t.path("forwarder_lld.dll");
    run(lld_dll(&lld).arg(&object));
    for image in [&dll, &lld] {
        let exports = readobj(&["--coff-exports"], image);
        assert!(exports.contains("Ordinal: 1"), "{exports}");
        assert!(exports.contains("Name: forwarded"), "{exports}");
        assert!(
            exports.contains("ForwardedTo: KERNEL32.GetCurrentProcessId"),
            "{exports}"
        );
    }
    let definition = std::fs::read_to_string(&definition).unwrap();
    assert!(
        definition.contains("forwarded=KERNEL32.GetCurrentProcessId @1"),
        "{definition}"
    );

    assert_client_exits_42(
        &t,
        "forwarder_client",
        "__declspec(dllimport) unsigned long __stdcall forwarded(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(forwarded() != 0 ? 42 : 41); }\n",
        &implib,
    );
}

/// A local target named only by `/EXPORT:public=target` is live even without
/// a relocation. If it resides in an archive, that directive must pull the
/// member before the export table resolves the alias.
#[test]
fn local_export_aliases_pull_archive_members() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "archive_export_root.c",
        "#pragma comment(linker, \"/export:public_answer=archive_answer\")\n\
         int root_marker = 1;\n",
    );
    let member = t.cc(
        "archive_export_member.c",
        "int archive_answer(void){ return 42; }\n",
    );
    let library = t.llvm_lib("archive_export.lib", &[&member]);

    let dll = t.path("archive_export.dll");
    let implib = t.path("archive_export_import.lib");
    run(bald_dll(&dll)
        .arg("--out-implib")
        .arg(&implib)
        .args([&root, &library]));
    let lld = t.path("archive_export_lld.dll");
    run(lld_dll(&lld).args([&root, &library]));
    for image in [&dll, &lld] {
        let exports = readobj(&["--coff-exports"], image);
        assert!(exports.contains("Name: public_answer"), "{exports}");
    }

    assert_client_exits_42(
        &t,
        "archive_export_client",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(public_answer()); }\n",
        &implib,
    );
}

/// Direct linker arguments use the same export grammar and liveness rules as
/// `.drectve`: a local alias pulls its otherwise-unreferenced archive member,
/// while a forwarder creates no local undefined symbol. The generated import
/// library must bind both forms for a real consumer.
#[test]
fn command_line_exports_match_lld_and_pull_archive_members() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc("command_export_root.c", "int root_marker = 1;\n");
    let member = t.cc(
        "command_export_member.c",
        "int archive_answer(void){ return 42; }\n",
    );
    let library = t.llvm_lib("command_export.lib", &[&member]);

    let local_export = "/EXPORT:public_answer=archive_answer,@9";
    let forwarded_export = "/export:process_id=KERNEL32.GetCurrentProcessId";
    let dll = t.path("command_export.dll");
    let implib = t.path("command_export_import.lib");
    run(bald_dll(&dll)
        .arg("--out-implib")
        .arg(&implib)
        .args([local_export, forwarded_export])
        .args([&root, &library]));
    let lld = t.path("command_export_lld.dll");
    run(lld_dll(&lld)
        .args([local_export, forwarded_export])
        .args([&root, &library]));
    for image in [&dll, &lld] {
        assert_answer_and_forwarder_exports(image);
    }

    assert_client_exits_42(
        &t,
        "command_export_client",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) unsigned long __stdcall process_id(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){\n\
             ExitProcess(public_answer() == 42 && process_id() != 0 ? 42 : 41);\n\
         }\n",
        &implib,
    );
}

/// What export `name` of `image` points at: its one import's jump thunk or
/// address slot, or the image base.
fn export_points_at(image: &Path, name: &str) -> String {
    let exports = readobj(&["--coff-exports"], image);
    let rva = exports
        .split(&format!("Name: {name}\n"))
        .nth(1)
        .and_then(|rest| rest.split("RVA:").nth(1))
        .map(|rva| hex(rva.lines().next().unwrap()))
        .unwrap_or_else(|| panic!("no export {name}:\n{exports}"));
    let imports = readobj(&["--coff-imports"], image);
    let slot = imports
        .split("ImportAddressTableRVA:")
        .nth(1)
        .map(|rva| hex(rva.lines().next().unwrap()));
    if rva == 0 {
        return "image base".into();
    }
    if Some(rva) == slot {
        return "slot".into();
    }
    let code = read_at_rva(image, rva, 6);
    let operand = u32::from_le_bytes(code[2..6].try_into().unwrap());
    // x86-64's `jmp *rel32(%rip)`, i386's `jmp *abs32`.
    let target = if header_field(image, "Magic").contains("0x20B") {
        (rva + 6).wrapping_add_signed(i64::from(operand as i32))
    } else {
        u64::from(operand).wrapping_sub(hex(&header_field(image, "ImageBase")))
    };
    if code[..2] == [0xff, 0x25] && Some(target) == slot {
        return "thunk".into();
    }
    format!("{rva:#x}")
}

/// An export may name an import, as lld-link exports it: the jump thunk
/// for its bare name, the address slot for its `__imp_` name. One naming
/// `__ImageBase` exports RVA 0. An absolute target has no RVA and is an
/// error (lld-link writes its value less the image base). GNU-style links
/// export a short import library's thunk too, as GNU ld does.
#[test]
fn exports_of_imports_and_the_image_base_match_lld() {
    if !tools() || !has("llvm-dlltool") || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let object = t.cc("export_import.c", "int dummy(void){ return 0; }\n");
    for (case, options, expected) in [
        ("thunk", &["/export:myexit=ExitProcess"][..], "thunk"),
        ("plain", &["/export:ExitProcess"][..], "thunk"),
        (
            "slot",
            &["/export:myexit=__imp_ExitProcess,DATA"][..],
            "slot",
        ),
        ("base", &["/export:myexit=__ImageBase"][..], "image base"),
    ] {
        let name = if case == "plain" {
            "ExitProcess"
        } else {
            "myexit"
        };
        let dll = t.path(&format!("export_{case}.dll"));
        run(bald_as_lld_link(t.dir.path())
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(format!("/out:{}", dll.display()))
            .args(options)
            .args([&object, &kernel32]));
        assert_eq!(export_points_at(&dll, name), expected, "{case}");
        let lld = t.path(&format!("export_{case}_lld.dll"));
        run(lld_dll(&lld).args(options).args([&object, &kernel32]));
        assert_eq!(export_points_at(&lld, name), expected, "lld-link {case}");
    }

    // A client calls ExitProcess through the DLL's thunk export, once the
    // slot export reads as the IAT's resolved address.
    let dll = t.path("export_runtime.dll");
    let implib = t.path("export_runtime.lib");
    run(bald_as_lld_link(t.dir.path())
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", dll.display()))
        .arg(format!("/implib:{}", implib.display()))
        .args([
            "/export:myexit=ExitProcess",
            "/export:slot=__imp_ExitProcess,DATA",
        ])
        .args([&object, &kernel32]));
    assert_client_exits_42(
        &t,
        "export_runtime_client",
        "__declspec(dllimport) void myexit(unsigned);\n\
         __declspec(dllimport) extern void (*slot)(unsigned);\n\
         void mainCRTStartup(void){ myexit(slot == 0 ? 41 : 42); }\n",
        &implib,
    );

    // i386: the C name `ExitProcess` finds the stdcall import `_ExitProcess@4`.
    let definition = t.path("kernel32_i386.def");
    fs::write(
        &definition,
        "LIBRARY kernel32.dll\nEXPORTS\nExitProcess@4\n",
    )
    .unwrap();
    let kernel32_i386 = t.path("kernel32_i386.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386", "-k", "-d"])
        .arg(&definition)
        .arg("-l")
        .arg(&kernel32_i386));
    let object_i386 = t.cc_target(
        "i686-pc-windows-msvc",
        "export_import_i386.c",
        "int dummy(void){ return 0; }\n",
    );
    for (linker, dll) in [("bald", "export_i386.dll"), ("lld", "export_i386_lld.dll")] {
        let dll = t.path(dll);
        let mut command = if linker == "bald" {
            bald_as_lld_link(t.dir.path())
        } else {
            reference_lld(Flavor::LldLink)
        };
        run(command
            .args(["/dll", "/noentry", "/nodefaultlib", "/machine:x86"])
            .arg(format!("/out:{}", dll.display()))
            .args(["/export:myexit=ExitProcess", "/export:ExitProcess"])
            .args([&object_i386, &kernel32_i386]));
        assert_eq!(export_points_at(&dll, "myexit"), "thunk", "{linker}");
        assert_eq!(export_points_at(&dll, "ExitProcess"), "thunk", "{linker}");
    }

    let absolute = t.path("absolute.s");
    fs::write(&absolute, "  .globl absval\n  .set absval, 0x1234\n").unwrap();
    let absolute_object = t.path("absolute.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&absolute_object)
        .arg(&absolute));
    // An absolute target exports its value less the image base, truncated
    // to 32 bits, as lld-link (and GNU ld) write it.
    let mut exported = Vec::new();
    for (linker, mut command) in [
        ("bald", bald_as_lld_link(t.dir.path())),
        ("lld", reference_lld(Flavor::LldLink)),
    ] {
        let dll = t.path(&format!("absolute_{linker}.dll"));
        run(command
            .args(["/dll", "/noentry", "/nodefaultlib", "/export:absval"])
            .arg(format!("/out:{}", dll.display()))
            .args([&object, &absolute_object]));
        let table = readobj(&["--coff-exports"], &dll);
        let rva = table
            .split("Name: absval")
            .nth(1)
            .and_then(|rest| rest.lines().find(|line| line.contains("RVA:")))
            .map(str::to_owned);
        exported.push(rva);
    }
    assert_eq!(
        exported[0].as_deref().map(str::trim),
        Some("RVA: 0x80001234")
    );
    assert_eq!(exported[0], exported[1]);

    // GNU style: a `.def` export of an import from a short import library.
    let definition = t.path("export_import.def");
    fs::write(&definition, "EXPORTS\n  myexit=ExitProcess\n").unwrap();
    let dll = t.path("export_gnu.dll");
    run(bald_dll(&dll).args([&object, &definition, &kernel32]));
    assert_eq!(export_points_at(&dll, "myexit"), "thunk");
}

/// A module-definition file is a PE control input, not an object. It may
/// appear before an archive, contributes the same export roots and forwarders
/// as `/EXPORT:`, and supplies the DLL name recorded in the import library.
#[test]
fn module_definition_exports_match_lld_and_bind_at_runtime() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let member = t.cc(
        "definition_export_member.c",
        "int definition_answer(void){ return 42; }\n",
    );
    let library = t.llvm_lib("definition_export.lib", &[&member]);

    // `/DEF:` identifies the format; the path need not end in `.def`.
    let definition = t.path("definition_export.exports");
    std::fs::write(
        &definition,
        "LIBRARY declared.dll BASE=6979321856\n\
         STACKSIZE 3145728,0\n\
         HEAPSIZE 0,36864\n\
         VERSION 0.5\n\
         EXPORTS public_answer=definition_answer @9\n\
                 process_id=KERNEL32.GetCurrentProcessId\n",
    )
    .unwrap();
    let dll = t.path("definition_export_physical.dll");
    let implib = t.path("definition_export_import.lib");
    run(bald_dll(&dll)
        .args([
            "--image-base=0x180000000",
            "--stack=0x500000,0xa000",
            "--heap=0x600000,0xb000",
            "--major-image-version=2",
            "--minor-image-version=3",
            "--out-implib",
        ])
        .arg(&implib)
        .arg(format!("/DeF:{}", definition.display()))
        .arg(&library));

    let lld = t.path("definition_export_lld.dll");
    run(lld_dll(&lld)
        .args([
            "/base:0x180000000",
            "/stack:0x500000,0xa000",
            "/heap:0x600000,0xb000",
            "/version:2.3",
        ])
        .arg(format!("/def:{}", definition.display()))
        .arg(&library));
    for image in [&dll, &lld] {
        assert_answer_and_forwarder_exports(image);
    }
    for (field, expected) in [
        ("MajorImageVersion", "2"),
        ("MinorImageVersion", "5"),
        ("SizeOfStackReserve", "3145728"),
        ("SizeOfStackCommit", "40960"),
        ("SizeOfHeapReserve", "6291456"),
        ("SizeOfHeapCommit", "36864"),
    ] {
        assert_eq!(header_field(&dll, field), expected, "bald {field}");
        assert_eq!(header_field(&lld, field), expected, "lld {field}");
    }
    for image in [&dll, &lld] {
        assert_eq!(
            hex(&header_field(image, "ImageBase")),
            0x1a0000000,
            "{} image base",
            image.display()
        );
    }
    assert!(
        contains_bytes(&std::fs::read(&implib).unwrap(), b"declared.dll\0"),
        "the definition's LIBRARY name did not reach the import library"
    );

    // A forwarder-only definition has no object to infer the machine from:
    // `/DEF:` alone must select PE (AMD64).
    let forward_definition = t.path("forward_only.input");
    std::fs::write(
        &forward_definition,
        "LIBRARY forward_only.dll\nEXPORTS tick=KERNEL32.GetTickCount\n",
    )
    .unwrap();
    let forward_dll = t.path("forward_only.dll");
    run(bald_dll(&forward_dll).arg(format!("/DEF:{}", forward_definition.display())));
    let exports = readobj(&["--coff-exports"], &forward_dll);
    assert!(exports.contains("Name: tick"), "{exports}");
    assert!(
        exports.contains("ForwardedTo: KERNEL32.GetTickCount"),
        "{exports}"
    );

    // The consumer loads the definition's logical DLL name, not the physical
    // output path used above.
    std::fs::copy(&dll, t.path("declared.dll")).unwrap();
    assert_client_exits_42(
        &t,
        "definition_export_client",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) unsigned long __stdcall process_id(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){\n\
             ExitProcess(public_answer() == 42 && process_id() != 0 ? 42 : 41);\n\
         }\n",
        &implib,
    );
}

/// A `LIBRARY` name without an extension takes `.dll`. lld-link's import
/// library names that DLL while its export directory names the output;
/// GNU ld's export directory and import library both name the `LIBRARY`.
#[test]
fn extensionless_library_names_take_dll() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("library_name.c", "int answer(void){ return 42; }\n");
    let definition = t.path("library_name.def");
    std::fs::write(&definition, "LIBRARY mylib\nEXPORTS answer\n").unwrap();
    let dll_name = |image: &Path| {
        let headers = run(Command::new("llvm-objdump").arg("-p").arg(image));
        let line = headers.lines().find(|line| line.contains("DLL name:"));
        line.unwrap_or_else(|| panic!("{headers}"))
            .trim()
            .to_owned()
    };
    let lld_link = |linker: &mut Command, name: &str| {
        run(linker
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(format!("/def:{}", definition.display()))
            .arg(format!("/out:{}", t.path(&format!("{name}.dll")).display()))
            .arg(format!(
                "/implib:{}",
                t.path(&format!("{name}.lib")).display()
            ))
            .arg(&object));
        let library = std::fs::read(t.path(&format!("{name}.lib"))).unwrap();
        assert!(contains_bytes(&library, b"answer\0mylib.dll\0"), "{name}");
        dll_name(&t.path(&format!("{name}.dll")))
    };
    assert_eq!(
        lld_link(&mut bald_as_lld_link(t.dir.path()), "bald"),
        "DLL name: bald.dll"
    );
    assert_eq!(
        lld_link(&mut reference_lld(Flavor::LldLink), "lld"),
        "DLL name: lld.dll"
    );
    let gnu = t.path("gnu.dll");
    let gnu_implib = t.path("gnu.lib");
    run(bald_dll(&gnu)
        .arg("--out-implib")
        .arg(&gnu_implib)
        .arg(&definition)
        .arg(&object));
    assert_eq!(dll_name(&gnu), "DLL name: mylib.dll");
    let library = std::fs::read(&gnu_implib).unwrap();
    assert!(contains_bytes(&library, b"answer\0mylib.dll\0"));
}

/// A `.def` file's image base and sizes read with C's base prefixes under
/// lld-link 23 and GNU ld alike: a leading `0` is octal, so `BASE=010000000`
/// is 0x200000 and `STACKSIZE 0200000,010` reserves 64 KiB. Bald read
/// such a number as decimal.
#[test]
fn definition_numbers_with_a_leading_zero_are_octal() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("octal.c", "int answer(void){ return 42; }\n");
    let definition = t.path("octal.def");
    fs::write(
        &definition,
        "LIBRARY octal BASE=010000000\nSTACKSIZE 0200000,010\nEXPORTS answer\n",
    )
    .unwrap();
    let fields = |image: &Path| {
        ["ImageBase", "SizeOfStackReserve", "SizeOfStackCommit"].map(|key| header_field(image, key))
    };
    let expected = ["0x200000", "65536", "8"].map(str::to_owned);
    for (tag, mut linker) in [
        ("bald", bald_as_lld_link(t.dir.path())),
        ("lld", reference_lld(Flavor::LldLink)),
    ] {
        let dll = t.path(&format!("octal_{tag}.dll"));
        run(linker
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(format!("/def:{}", definition.display()))
            .arg(format!("/out:{}", dll.display()))
            .arg(&object));
        assert_eq!(fields(&dll), expected, "{tag}");
    }
    let gnu = t.path("octal_gnu.dll");
    run(bald_dll(&gnu).arg(&definition).arg(&object));
    assert_eq!(fields(&gnu), expected, "GNU-style");
}

/// lld-link's import library names a `LIBRARY`'s DLL without its directory
/// (the host's: `/` everywhere), whatever dots the directory has.
#[test]
fn library_names_lose_their_directory_in_lld_link_import_libraries() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("library_dir.c", "int answer(void){ return 42; }\n");
    let definition = t.path("library_dir.def");
    for (library, expected) in [("\"d/x\"", "x.dll"), ("d/x.y/z", "z.dll")] {
        std::fs::write(&definition, format!("LIBRARY {library}\nEXPORTS answer\n")).unwrap();
        let mut linkers = [
            bald_as_lld_link(t.dir.path()),
            reference_lld(Flavor::LldLink),
        ];
        for linker in &mut linkers {
            let implib = t.path("library_dir.lib");
            run(linker
                .args(["/dll", "/noentry", "/nodefaultlib"])
                .arg(format!("/def:{}", definition.display()))
                .arg(format!("/out:{}", t.path("library_dir.dll").display()))
                .arg(format!("/implib:{}", implib.display()))
                .arg(&object));
            let bytes = std::fs::read(&implib).unwrap();
            let named = format!("answer\0{expected}\0");
            assert!(
                contains_bytes(&bytes, named.as_bytes()),
                "{linker:?} with LIBRARY {library}"
            );
        }
    }
}

/// Without `/OUT`, lld-link names the output after the `/DEF` file's
/// `LIBRARY` or `NAME` (directory and all, `.exe` for a `NAME`), and
/// otherwise after the first input that is not the `/DEF` file.
#[test]
fn definition_names_the_output_without_out() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("g.c", "int answer(void){ return 42; }\n");
    for (definition, outputs) in [
        ("EXPORTS answer\n", &["g.dll", "g.lib"][..]),
        (
            "LIBRARY mylib\nEXPORTS answer\n",
            &["mylib.dll", "mylib.lib"],
        ),
        ("LIBRARY \"d/x\"\nEXPORTS answer\n", &["d/x.dll", "d/x.lib"]),
        ("NAME prog\nEXPORTS answer\n", &["prog.exe", "prog.lib"]),
        ("LIBRARY my.lib2\nEXPORTS answer\n", &["my.lib2", "my.lib"]),
    ] {
        for linker in ["bald", "lld"] {
            let dir = t.path(&format!("{linker}-{}", definition.len()));
            fs::create_dir_all(dir.join("sub")).unwrap();
            fs::create_dir_all(dir.join("d")).unwrap();
            fs::copy(&object, dir.join("sub/g.obj")).unwrap();
            fs::write(dir.join("n.def"), definition).unwrap();
            let mut command = if linker == "bald" {
                bald_as_lld_link(t.dir.path())
            } else {
                reference_lld(Flavor::LldLink)
            };
            run(command.current_dir(&dir).args([
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/def:n.def",
                "sub/g.obj",
            ]));
            for output in outputs {
                assert!(
                    dir.join(output).exists(),
                    "{linker}: {definition} gave no {output}"
                );
            }
            assert!(!dir.join("n.dll").exists(), "{linker}: {definition}");
        }
    }
}

/// `/EXPORT` is a PE image feature, not a DLL-only feature. Executables may
/// expose an export directory without acquiring IMAGE_FILE_DLL semantics.
#[test]
fn pe_executables_honor_export_directives() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "exe_export.c",
        "__declspec(dllexport) int executable_api(void){ return 42; }\n\
         void mainCRTStartup(void){}\n",
    );
    let bald = t.link_bald("exe_export.exe", "mainCRTStartup", &[&object]);
    let lld = t.link_lld("exe_export_lld.exe", "mainCRTStartup", &[&object]);
    for image in [&bald, &lld] {
        let exports = readobj(&["--coff-exports"], image);
        assert!(exports.contains("Name: executable_api"), "{exports}");
        assert!(!readobj(&["--file-headers"], image).contains("IMAGE_FILE_DLL"));
    }
}

#[test]
fn export_side_outputs_do_not_change_the_image() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    for target in ["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
        let object = t.cc_target(
            target,
            "side.c",
            "__declspec(dllexport) int counter = 7;\n\
             __declspec(dllexport) int value(void) { return counter; }",
        );
        let image = t.path("side.dll");
        let definition = t.path("side.def");
        let library = t.path("side.lib");
        let mut expected = None;
        for (write_def, write_lib) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut command = Command::new(bald_executable());
            command
                .env("BALD_CACHE", "0")
                .args(["--no-fork", "-shared", "-o"])
                .arg(&image)
                .arg(&object);
            if write_def {
                command.arg("--output-def").arg(&definition);
            }
            if write_lib {
                command.arg("--out-implib").arg(&library);
            }
            run(&mut command);
            let bytes = std::fs::read(&image).unwrap();
            assert_eq!(expected.get_or_insert_with(|| bytes.clone()), &bytes);
            if write_def {
                let text = std::fs::read_to_string(&definition).unwrap();
                assert!(
                    text.lines()
                        .any(|line| line.contains("counter") && line.contains("DATA"))
                );
                assert!(text.contains("value"));
            }
            if write_lib {
                assert!(std::fs::metadata(&library).unwrap().len() > 0);
            }
        }
    }
}

/// Tentative definitions have section number zero, but still become exported
/// data. A strong definition must override a tentative one in either order.
#[test]
fn auto_exports_include_allocated_commons_as_data() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    for (target, machine) in [
        ("x86_64-w64-windows-gnu", "i386pep"),
        ("i686-w64-windows-gnu", "i386pe"),
        ("aarch64-w64-windows-gnu", "arm64pe"),
    ] {
        let common = t.cc_flags(
            target,
            "common.c",
            "int common, unused, hidden, replacement;\n\
             int answer(void){ return common; }\n",
            &["-fcommon"],
        );
        let strong = t.cc_target(target, "strong.c", "int replacement(void){ return 42; }");
        for gc in [false, true] {
            for objects in [[&common, &strong], [&strong, &common]] {
                let dll = t.path("common.dll");
                let definition = t.path("common.def");
                let implib = t.path("common.lib");
                let mut command = bald_dll(&dll);
                command.args(["--export-all-symbols", "--exclude-symbols=hidden"]);
                command.arg(if gc {
                    "--gc-sections"
                } else {
                    "--no-gc-sections"
                });
                run(command
                    .arg("--output-def")
                    .arg(&definition)
                    .arg("--out-implib")
                    .arg(&implib)
                    .args(objects));
                let names = |image: &Path| -> Vec<String> {
                    readobj(&["--coff-exports"], image)
                        .lines()
                        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
                        .collect()
                };
                assert_eq!(names(&dll), ["answer", "common", "replacement", "unused"]);
                let text = std::fs::read_to_string(&definition).unwrap();
                for name in ["common", "unused"] {
                    assert!(
                        text.lines()
                            .any(|line| line.split_whitespace().next() == Some(name)
                                && line.contains("DATA")),
                        "{text}"
                    );
                }
                assert!(
                    text.lines()
                        .any(|line| line.split_whitespace().next() == Some("replacement")
                            && !line.contains("DATA")),
                    "{text}"
                );
                let imports = readobj(&["--all"], &implib);
                assert!(imports.contains("Type: data"), "{imports}");
                let reference = t.path("common-lld.dll");
                run(reference_lld(Flavor::LdLld)
                    .args([
                        "-m",
                        machine,
                        "--dll",
                        "--export-all-symbols",
                        "--exclude-symbols=hidden",
                        "-e",
                        "answer",
                        "-o",
                    ])
                    .arg(&reference)
                    .args(objects));
                assert_eq!(names(&dll), names(&reference));
            }
        }
        if machine == "i386pep" {
            assert_client_exits_42(
                &t,
                "common_client",
                "__declspec(dllimport) int common;\n\
                 __declspec(dllimport) int answer(void);\n\
                 __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
                 void mainCRTStartup(void){ common = 42; ExitProcess(answer()); }\n",
                &t.path("common.lib"),
            );
        }
    }
}

#[test]
fn explicit_i386_exports_find_decorated_common_targets() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "i686-pc-windows-msvc",
        "common.c",
        "int common;",
        &["-fcommon"],
    );
    let dll = t.path("common.dll");
    let library = t.path("common.lib");
    run(bald_dll(&dll)
        .args(["/EXPORT:common,DATA", "/MACHINE:X86"])
        .arg("--out-implib")
        .arg(&library)
        .arg(&object));
    let reference = t.path("reference.dll");
    run(lld_dll(&reference)
        .args(["/EXPORT:common,DATA", "/MACHINE:X86"])
        .arg(&object));
    for image in [&dll, &reference] {
        let exports = readobj(&["--coff-exports"], image);
        assert!(exports.contains("Name: common"), "{exports}");
        assert!(!exports.contains("RVA: 0x0"), "{exports}");
    }
    let client = t.cc_target(
        "i686-pc-windows-msvc",
        "client.c",
        "__declspec(dllimport) int common; void mainCRTStartup(void){ common = 42; }",
    );
    let image = t.link_bald("client.exe", "_mainCRTStartup", &[&client, &library]);
    assert!(readobj(&["--coff-imports"], &image).contains("common"));
}

/// lld-link (not MinGW) takes an i386 export name with an `@` as a symbol
/// spelled out: `mul@8` names `mul@8`, not the stdcall `_mul@8`, so it is
/// undefined. Bald found `_mul@8` and exported `mul@8` from the DLL while
/// its import library had importers load `mul`.
#[test]
fn i386_lld_link_exports_with_an_at_name_symbols_as_spelled() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        "i686-pc-windows-msvc",
        "mul.c",
        "int __stdcall mul(int a, int b) { return a * b; }",
    );
    fs::write(t.path("mul.def"), "LIBRARY mul\nEXPORTS\n  mul@8\n").unwrap();
    let def = format!("/def:{}", t.path("mul.def").display());
    for option in ["/export:mul@8", def.as_str()] {
        let flags = ["/dll", "/noentry", "/nodefaultlib", "/machine:x86", option];
        let theirs = run_err(
            reference_lld(Flavor::LldLink)
                .args(flags)
                .arg(format!("/out:{}", t.path("theirs.dll").display()))
                .arg(&object),
        );
        assert!(theirs.contains("undefined symbol: mul@8"), "{theirs}");
        let ours = run_err(
            bald_as_lld_link(t.dir.path())
                .args(flags)
                .arg(format!("/out:{}", t.path("ours.dll").display()))
                .arg(&object),
        );
        assert!(ours.contains("`mul@8` is undefined"), "{ours}");
    }
    // Its decorated spelling exports it, by that name.
    let dll = t.path("mul.dll");
    run(bald_as_lld_link(t.dir.path())
        .args(["/dll", "/noentry", "/nodefaultlib", "/export:_mul@8"])
        .arg(format!("/out:{}", dll.display()))
        .arg(&object));
    assert!(readobj(&["--coff-exports"], &dll).contains("Name: _mul@8"));
}

/// An i386 export of an undecorated name names its C symbol, `_` added,
/// under lld-link and GNU ld alike: `_bar` is `__bar` and `foo` is
/// `_foo`, so both are undefined though symbols spelled `_bar` and `foo`
/// exist. Bald took those spellings as they were and exported them.
#[test]
fn i386_exports_name_c_symbols_even_beside_their_own_spelling() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let source = t.path("spelled.s");
    fs::write(
        &source,
        "  .text\n  .globl foo, _bar, _baz\nfoo: ret\n_bar: ret\n_baz: ret\n",
    )
    .unwrap();
    let object = t.path("spelled.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "i686-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    let gnu_ld = has("i686-w64-mingw32-ld");
    for (index, name) in ["_bar", "foo", "baz"].into_iter().enumerate() {
        let def = t.path(&format!("spelled{index}.def"));
        fs::write(&def, format!("LIBRARY spelled\nEXPORTS\n  {name}\n")).unwrap();
        let lld_link = |mut command: Command, tag: &str| {
            command
                .args(["/dll", "/noentry", "/nodefaultlib", "/machine:x86"])
                .args(["/safeseh:no", &format!("/def:{}", def.display())])
                .arg(format!(
                    "/out:{}",
                    t.path(&format!("{tag}{index}.dll")).display()
                ))
                .arg(&object)
                .output()
                .unwrap()
                .status
                .success()
        };
        let gnu = |mut command: Command, tag: &str| {
            command
                .args(["-m", "i386pe", "--shared", "-o"])
                .arg(t.path(&format!("{tag}{index}.dll")))
                .args([&object, &def])
                .output()
                .unwrap()
                .status
                .success()
        };
        let defined = name == "baz";
        let mut bald = Command::new(bald_executable());
        bald.arg("--no-fork");
        assert_eq!(gnu(bald, "gnu_bald"), defined, "{name} GNU-style");
        if gnu_ld {
            let ld = Command::new("i686-w64-mingw32-ld");
            assert_eq!(gnu(ld, "gnu_ld"), defined, "{name} GNU ld");
        }
        let bald = bald_as_lld_link(t.dir.path());
        assert_eq!(lld_link(bald, "bald"), defined, "{name} lld-link style");
        let lld = reference_lld(Flavor::LldLink);
        assert_eq!(lld_link(lld, "lld"), defined, "{name} lld-link");
    }
}

#[test]
fn i386_exports_resolve_weak_and_alternate_names_before_gc() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    for (stem, source) in [
        (
            "weak",
            "__attribute__((weak)) int chosen(void){ return 42; }",
        ),
        (
            "alternate",
            "#pragma comment(linker, \"/alternatename:_chosen=_fallback\")\n\
                       int fallback(void){ return 42; }",
        ),
    ] {
        let object = t.cc_flags(
            "i686-pc-windows-msvc",
            &format!("{stem}.c"),
            source,
            &["-ffunction-sections"],
        );
        for gc in [false, true] {
            let dll = t.path(&format!("{stem}.dll"));
            let library = dll.with_extension("lib");
            run(bald_dll(&dll)
                .arg("/EXPORT:chosen")
                .arg(if gc {
                    "--gc-sections"
                } else {
                    "--no-gc-sections"
                })
                .arg("--out-implib")
                .arg(&library)
                .arg(&object));
            let reference = t.path("reference.dll");
            run(lld_dll(&reference)
                .arg("/EXPORT:chosen")
                .arg(if gc { "/opt:ref" } else { "/opt:noref" })
                .arg(&object));
            for image in [&dll, &reference] {
                let exports = readobj(&["--coff-exports"], image);
                assert!(exports.contains("Name: chosen"), "{exports}");
                assert!(!exports.contains("RVA: 0x0"), "{exports}");
            }
            let client = t.cc_target(
                "i686-pc-windows-msvc",
                "client.c",
                "__declspec(dllimport) int chosen(void);\n\
                 __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
                 void mainCRTStartup(void){ ExitProcess(chosen()); }",
            );
            let kernel32 = Path::new("/usr/i686-w64-mingw32/lib/libkernel32.a");
            if kernel32.exists() {
                let exe = t.link_bald(
                    "client.exe",
                    "_mainCRTStartup",
                    &[&client, &library, kernel32],
                );
                assert_runs_42(&exe);
            }
        }
    }
}

#[test]
fn i386_command_line_exports_are_gc_roots_and_safe_icf_constraints() {
    if !tools() {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "i686-pc-windows-msvc",
        "functions.c",
        "int one(void){ return 42; } int two(void){ return 42; }",
        &["-ffunction-sections", "-faddrsig"],
    );
    for gc in [false, true] {
        for (icf, distinct) in [("safe", true), ("all", false)] {
            let dll = t.path("functions.dll");
            run(bald_dll(&dll)
                .args(["/EXPORT:one", "/EXPORT:two"])
                .arg(if gc {
                    "--gc-sections"
                } else {
                    "--no-gc-sections"
                })
                .arg(format!("--icf={icf}"))
                .arg(&object));
            let exports = readobj(&["--coff-exports"], &dll);
            let addresses: Vec<_> = exports
                .lines()
                .filter_map(|line| line.trim().strip_prefix("RVA: "))
                .map(str::to_owned)
                .collect();
            assert_eq!(addresses.len(), 2, "{exports}");
            assert!(
                addresses.iter().all(|address| address != "0x0"),
                "{exports}"
            );
            assert_eq!(addresses[0] != addresses[1], distinct, "{icf}: {exports}");
            let reference = t.path("reference.dll");
            run(lld_dll(&reference)
                .args(["/EXPORT:one", "/EXPORT:two"])
                .arg(if gc { "/opt:ref" } else { "/opt:noref" })
                .arg(if distinct { "/opt:noicf" } else { "/opt:icf" })
                .arg(&object));
            let lld = readobj(&["--coff-exports"], &reference);
            assert!(
                lld.contains("Name: one") && lld.contains("Name: two"),
                "{lld}"
            );
        }
    }
}

#[test]
fn decorated_exports_pull_static_library_members() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    for (target, machine, stem, source) in [
        (
            "i686-pc-windows-msvc",
            "X86",
            "cdecl.c",
            "int chosen(void){ return 42; }",
        ),
        (
            "i686-pc-windows-msvc",
            "X86",
            "weak.c",
            "__attribute__((weak)) int chosen(void){ return 42; }",
        ),
        (
            "i686-pc-windows-msvc",
            "X86",
            "stdcall.c",
            "int __stdcall chosen(int x){ return x + 42; }",
        ),
        (
            "i686-pc-windows-msvc",
            "X86",
            "fastcall.c",
            "int __fastcall chosen(int x){ return x + 42; }",
        ),
        (
            "i686-pc-windows-msvc",
            "X86",
            "cpp32.cpp",
            "int chosen(void){ return 42; }",
        ),
        (
            "x86_64-pc-windows-msvc",
            "X64",
            "cpp64.cpp",
            "int chosen(void){ return 42; }",
        ),
    ] {
        let member = t.cc_flags(target, stem, source, &["-ffunction-sections"]);
        let library = t.llvm_lib(&format!("{stem}.lib"), &[&member]);
        for definition in [false, true] {
            let dll = t.path("member.dll");
            let reference = t.path("reference.dll");
            let def = t.path("member.def");
            std::fs::write(
                &def,
                "EXPORTS\npublic_answer=chosen @9\nprocess_id=KERNEL32.GetCurrentProcessId\n",
            )
            .unwrap();
            let mut bald = Command::new(bald_executable());
            bald.args(["--no-fork", "/DLL", "/NOENTRY", "/OPT:REF"])
                .arg(format!("/MACHINE:{machine}"))
                .arg(format!("/OUT:{}", dll.display()));
            let mut lld = lld_dll(&reference);
            lld.arg(format!("/MACHINE:{machine}")).arg("/OPT:REF");
            for command in [&mut bald, &mut lld] {
                if definition {
                    command.arg(format!("/DEF:{}", def.display()));
                } else {
                    command.args([
                        "/EXPORT:public_answer=chosen,@9",
                        "/EXPORT:process_id=KERNEL32.GetCurrentProcessId",
                    ]);
                }
                run(command.arg(&library));
            }
            for image in [&dll, &reference] {
                let exports = readobj(&["--coff-exports"], image);
                assert!(
                    exports.contains("Ordinal: 9") && exports.contains("Name: public_answer"),
                    "{exports}"
                );
                assert!(exports.contains("Name: process_id"), "{exports}");
                assert!(!exports.contains("RVA: 0x0"), "{exports}");
            }
            // Installed LLD decorates the DLL name in i386 .def forwarders;
            // the local export above is the archive-extraction comparison.
            assert_answer_and_forwarder_exports(&dll);
        }
    }
}

#[test]
fn a_default_library_can_supply_a_decorated_export() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    for function in [
        "int chosen(void){ return 42; }",
        "int __stdcall chosen(int x){ return x + 42; }",
    ] {
        let member = t.cc_flags(
            "i686-pc-windows-msvc",
            "late.c",
            function,
            &["-ffunction-sections"],
        );
        t.llvm_lib("late.lib", &[&member]);
        let root = t.cc_target(
            "i686-pc-windows-msvc",
            "root.c",
            "#pragma comment(lib, \"late.lib\")\nint root_marker = 1;",
        );
        let unused = t.cc_target(
            "i686-pc-windows-msvc",
            "unused.c",
            "int unused(void){ return 0; }",
        );
        let library = t.llvm_lib("initial.lib", &[&unused]);
        let dll = t.path("late.dll");
        let reference = t.path("reference.dll");
        let mut bald = Command::new(bald_executable());
        bald.args([
            "--no-fork",
            "/DLL",
            "/NOENTRY",
            "/MACHINE:X86",
            "/EXPORT:chosen",
        ])
        .arg(format!("/OUT:{}", dll.display()));
        let mut lld = reference_lld(Flavor::LldLink);
        lld.args(["/DLL", "/NOENTRY", "/MACHINE:X86", "/EXPORT:chosen"])
            .arg(format!("/OUT:{}", reference.display()));
        for command in [&mut bald, &mut lld] {
            run(command
                .arg(format!("/LIBPATH:{}", t.path("").display()))
                .args([&root, &library]));
        }
        for image in [&dll, &reference] {
            let exports = readobj(&["--coff-exports"], image);
            assert!(exports.contains("Name: chosen"), "{exports}");
            assert!(!exports.contains("RVA: 0x0"), "{exports}");
        }
    }
}

#[test]
fn decorated_archive_candidates_do_not_replace_existing_exports() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let member = t.cc_target(
        "i686-pc-windows-msvc",
        "member.c",
        "int missing(void); int chosen(void){ return missing(); }",
    );
    let library = t.llvm_lib("unused.lib", &[&member]);
    let source = "int chosen(void){ return 42; }";
    {
        let object = t.cc_target("i686-pc-windows-msvc", "existing.c", source);
        let dll = t.path("existing.dll");
        let reference = t.path("reference.dll");
        run(Command::new(bald_executable())
            .args([
                "--no-fork",
                "/DLL",
                "/NOENTRY",
                "/MACHINE:X86",
                "/EXPORT:chosen",
            ])
            .arg(format!("/OUT:{}", dll.display()))
            .args([&object, &library]));
        run(lld_dll(&reference)
            .args(["/MACHINE:X86", "/EXPORT:chosen"])
            .args([&object, &library]));
        for image in [&dll, &reference] {
            let exports = readobj(&["--coff-exports"], image);
            assert!(exports.contains("Name: chosen"), "{exports}");
            assert!(!exports.contains("RVA: 0x0"), "{exports}");
        }
    }
}

#[test]
fn a_weak_export_does_not_pull_an_unreferenced_strong_archive_definition() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: COFF tools unavailable");
        return;
    }
    let t = P::new();
    let weak = t.cc_target(
        "i686-pc-windows-msvc",
        "weak.c",
        "__attribute__((weak)) int chosen(void){ return 42; }",
    );
    let strong = t.cc_target(
        "i686-pc-windows-msvc",
        "strong.c",
        "int chosen(void){ return 43; }",
    );
    let library = t.llvm_lib("strong.lib", &[&strong]);
    let client = t.cc_target(
        "i686-pc-windows-msvc",
        "client.c",
        "__declspec(dllimport) int chosen(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(chosen()); }",
    );
    let dll = t.path("weak.dll");
    let implib = t.path("weak-exports.lib");
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "/DLL",
            "/NOENTRY",
            "/MACHINE:X86",
            "/EXPORT:chosen",
        ])
        .arg(format!("/OUT:{}", dll.display()))
        .arg(format!("/IMPLIB:{}", implib.display()))
        .args([&weak, &library]));
    let reference = t.path("reference.dll");
    run(lld_dll(&reference)
        .args(["/MACHINE:X86", "/EXPORT:chosen"])
        .args([&weak, &library]));
    let kernel32 = Path::new("/usr/i686-w64-mingw32/lib/libkernel32.a");
    if kernel32.exists() {
        // Installed LLD offers the weak fallback's spelling in its import
        // library. Bald's import library can consume either DLL by public name.
        let exe = t.link_bald(
            "client.exe",
            "_mainCRTStartup",
            &[&client, &implib, kernel32],
        );
        assert_runs_42(&exe);
        std::fs::copy(&reference, &dll).unwrap();
        assert_runs_42(&exe);
    }
}

/// A name exported more than once resolves as lld-link 23's fixupExports()
/// does. A later request for another target is ignored silently, as is one
/// identical to the kept request. Otherwise a command-line or `.def` request
/// replaces a `.drectve` one silently, while any other conflict, two
/// directives included, keeps the first and warns (lld-link 22 and older let
/// the last directive win). A specification is kept or replaced whole. An
/// ordinal requested twice fails the link, even for one export.
#[test]
fn conflicting_duplicate_exports_resolve_like_lld() {
    if !tools() || !has("llvm-nm") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let first = t.cc(
        "duplicate_first.c",
        r#"
#pragma comment(linker, "/export:one")
#pragma comment(linker, "/export:two")
#pragma comment(linker, "/export:foo=one,@5")
#pragma comment(linker, "/export:bar=one,DATA")
int one(void){ return 1; }
int two(void){ return 2; }
"#,
    );
    let second = t.cc(
        "duplicate_second.c",
        r#"
#pragma comment(linker, "/export:foo=two,@6")
#pragma comment(linker, "/export:bar=one,PRIVATE")
#pragma comment(linker, "/export:baz=two,@8,NONAME")
int three(void){ return 3; }
"#,
    );
    let definition = t.path("duplicate.def");
    fs::write(&definition, "EXPORTS\n  q=one @3 DATA\n").unwrap();
    let definition = format!("/def:{}", definition.display());
    let second = second.display().to_string();
    // (case, extra inputs and options, whether both linkers warn)
    let cases: [(&str, Vec<&str>, bool); 7] = [
        ("objects", vec![&second], true),
        (
            "replace",
            vec!["/export:foo=one,@7", "/export:bar=one,PRIVATE"],
            false,
        ),
        ("target", vec!["/export:foo=two,@7"], false),
        ("directive", vec![&second, "/export:baz=two,@9"], true),
        ("definition", vec!["/export:q=one,@4", &definition], true),
        (
            "flags",
            vec!["/export:baz=two,DATA", "/export:baz=two,PRIVATE"],
            true,
        ),
        (
            "ordinals",
            vec!["/export:baz=two,@9", "/export:baz=two,@10,NONAME"],
            true,
        ),
    ];
    for (case, extra, warns) in cases {
        let dll = t.path(&format!("duplicate_{case}.dll"));
        let implib = t.path(&format!("duplicate_{case}.lib"));
        let output = bald_lld_dll(&t, &dll)
            .arg(format!("/implib:{}", implib.display()))
            .arg(&first)
            .args(&extra)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{case}: {stderr}");
        assert_eq!(
            stderr.contains("specified multiple times"),
            warns,
            "{case}: {stderr}"
        );
        let lld = t.path(&format!("duplicate_{case}_lld.dll"));
        let lld_implib = t.path(&format!("duplicate_{case}_lld.lib"));
        let output = lld_dll(&lld)
            .arg(format!("/implib:{}", lld_implib.display()))
            .arg(&first)
            .args(&extra)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{case}: {stderr}");
        assert_eq!(stderr.contains("duplicate"), warns, "{case}: {stderr}");
        assert_eq!(
            export_identity(&dll, &implib),
            export_identity(&lld, &lld_implib),
            "{case}"
        );
    }
    // lld-link checks ordinals before it merges names, so even a repeated
    // request fails.
    let repeated = ["/export:baz=two,@9", "/export:baz=two,@9"];
    let dll = t.path("duplicate_ordinal.dll");
    let output = (bald_lld_dll(&t, &dll).arg(&first).args(repeated))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("requests ordinal 9 more than once"),
        "{stderr}"
    );
    let output = lld_dll(&dll).arg(&first).args(repeated).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("duplicate export ordinal"), "{stderr}");
}

/// lld-link takes every export's target as a reference before it merges
/// duplicates, so a request it ignores still needs its target defined. GNU
/// ld, which bald's GNU-style links follow, does not look at it.
#[test]
fn ignored_duplicate_exports_still_need_their_targets() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "duplicate_undefined.c",
        "#pragma comment(linker, \"/export:foo\")\n\
         int foo(void){ return 1; }\nint bar(void){ return 2; }\n",
    );
    for (options, links) in [
        (&["/export:foo=nonexistent"][..], false),
        (&["/export:baz=bar", "/export:baz=nonexistent"][..], false),
        (&["/export:baz=bar", "/export:baz=foo"][..], true),
    ] {
        let dll = t.path("duplicate_undefined.dll");
        let output = bald_as_lld_link(t.dir.path())
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(format!("/out:{}", dll.display()))
            .arg(&object)
            .args(options)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), links, "{options:?}: {stderr}");
        if !links {
            assert!(
                stderr.contains("targets symbol `nonexistent` in an ignored duplicate export"),
                "{stderr}"
            );
        }
        let output = lld_dll(&t.path("duplicate_undefined_lld.dll"))
            .arg(&object)
            .args(options)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), links, "lld-link {options:?}");
        if !links {
            assert!(stderr.contains("undefined symbol: nonexistent"), "{stderr}");
        }
    }
    let definition = t.path("duplicate_undefined.def");
    fs::write(&definition, "EXPORTS\n  foo=nonexistent\n").unwrap();
    run(bald_dll(&t.path("duplicate_undefined_gnu.dll")).args([&object, &definition]));
}

/// Each export's ordinal and name with its target spelled as the plain export
/// `one` or `two` sharing its RVA, and the import library's defined symbols
/// (whose `D`/`T` types and presence carry `DATA` and `PRIVATE`).
fn export_identity(image: &Path, implib: &Path) -> (Vec<String>, Vec<String>) {
    let exports = readobj(&["--coff-exports"], image);
    let mut rows = Vec::new();
    let mut row = String::new();
    for line in exports.lines().map(str::trim) {
        if line.starts_with("Ordinal:") || line.starts_with("Name:") {
            row.push_str(line);
            row.push(' ');
        } else if let Some(rva) = line.strip_prefix("RVA:") {
            rows.push((std::mem::take(&mut row), rva.trim().to_string()));
        }
    }
    let rva_of = |name: &str| {
        let suffix = format!("Name: {name} ");
        rows.iter()
            .find(|(row, _)| row.ends_with(&suffix))
            .map(|(_, rva)| rva.clone())
            .unwrap()
    };
    let (one, two) = (rva_of("one"), rva_of("two"));
    let targets = rows
        .iter()
        .map(|(row, rva)| {
            let target = if *rva == one {
                "one"
            } else if *rva == two {
                "two"
            } else {
                rva
            };
            format!("{row}-> {target}")
        })
        .collect();
    let mut symbols: Vec<String> = run(Command::new("llvm-nm").arg(implib))
        .lines()
        .filter(|line| line.contains(" T ") || line.contains(" D "))
        .map(|line| line[9..].to_string())
        .collect();
    symbols.sort();
    (targets, symbols)
}

/// Each export of `image` as `name@ordinal` (`@ordinal` without a name).
fn export_table(image: &Path) -> Vec<String> {
    let mut table = Vec::new();
    let mut ordinal = String::new();
    for line in readobj(&["--coff-exports"], image).lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Ordinal: ") {
            ordinal = value.to_owned();
        } else if let Some(name) = line.strip_prefix("Name:") {
            table.push(format!("{}@{ordinal}", name.trim()));
        }
    }
    table
}

/// Link a DLL of `definition` over functions named like export attributes,
/// with Bald and the reference linker: lld-link 23, or with `gnu`, GNU ld.
/// The export tables, or `None` for each that fails.
fn definition_exports(
    t: &P,
    name: &str,
    definition: &str,
    gnu: bool,
) -> Option<[Option<Vec<String>>; 2]> {
    let source = t.path("attribute_names.s");
    let names = "f1, f2, f3, data, Data, noname, private, NONAME, Private";
    fs::write(
        &source,
        format!(
            "  .text\n  .globl {names}\n{}",
            names
                .split(", ")
                .map(|n| format!("{n}: ret\n"))
                .collect::<String>()
        ),
    )
    .unwrap();
    let object = t.path("attribute_names.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    let def = t.path(&format!("{name}.def"));
    fs::write(&def, definition).unwrap();
    let links: [(&str, Command); 2] = if gnu {
        if !has("x86_64-w64-mingw32-ld") {
            return None;
        }
        let mut bald = Command::new(bald_executable());
        bald.args(["--no-fork", "-m", "i386pep", "--shared"]);
        let mut ld = Command::new("x86_64-w64-mingw32-ld");
        ld.arg("--shared");
        [("bald", bald), ("ld", ld)]
    } else {
        [
            ("bald", bald_as_lld_link(t.dir.path())),
            ("lld", reference_lld(Flavor::LldLink)),
        ]
    };
    Some(links.map(|(tag, mut command)| {
        let out = t.path(&format!("{name}_{tag}.dll"));
        if gnu {
            command.arg("-o").arg(&out);
        } else {
            command.args(["/dll", "/noentry", "/nodefaultlib"]);
            command.arg(format!("/out:{}", out.display()));
            command.arg(format!("/def:{}", def.display()));
        }
        command.arg(&object);
        if gnu {
            command.arg(&def);
        }
        let output = command.output().unwrap();
        output.status.success().then(|| export_table(&out))
    }))
}

/// `.def` export attributes are keywords only in the spellings the
/// reference reads: lld-link 23 the upper-case one, GNU ld also the
/// lower-case one. Any other spelling is the next export.
#[test]
fn module_definition_attributes_are_read_as_the_reference_spells_them() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (index, (definition, gnu, expected)) in [
        ("EXPORTS\n f1 data\n", false, &["data@1", "f1@2"][..]),
        ("EXPORTS\n f1 Data\n", false, &["Data@1", "f1@2"]),
        ("EXPORTS\n f1 @3 noname\n", false, &["f1@3", "noname@4"]),
        ("EXPORTS\n f1 private\n", false, &["f1@1", "private@2"]),
        ("EXPORTS\n f1 DATA\n", false, &["f1@1"]),
        ("EXPORTS\n f1\n DATA\n f2\n", false, &["f1@1", "f2@2"]),
        ("EXPORTS f1 f2 f3\n", false, &["f1@1", "f2@2", "f3@3"]),
        ("EXPORTS\n f1 data\n", true, &["f1@1"]),
        ("EXPORTS\n f1 Data\n", true, &["Data@1", "f1@2"]),
        ("EXPORTS\n f1 @3 noname\n", true, &["@3"]),
        ("EXPORTS\n f1 private\n", true, &["f1@1"]),
        ("EXPORTS\n f1 Private\n", true, &["Private@1", "f1@2"]),
        ("EXPORTS\n f1\n data\n f2\n", true, &["f1@1", "f2@2"]),
        ("EXPORTS\n f1 f2 f3\n", true, &["f1@1", "f2@2", "f3@3"]),
    ]
    .into_iter()
    .enumerate()
    {
        let Some([bald, reference]) =
            definition_exports(&t, &format!("attributes{index}"), definition, gnu)
        else {
            continue;
        };
        let expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            reference.as_ref(),
            Some(&expected),
            "{definition:?} gnu={gnu}"
        );
        assert_eq!(bald, reference, "{definition:?} gnu={gnu}");
    }
}

/// lld-link 23's `.def` ordinals: `@` takes the next token, even on the
/// next line; a number it cannot read, 0 or none is no ordinal; an `@`
/// word that is no number is the next export. GNU ld rejects these, and
/// reads `0x` and `0` prefixes as C's hexadecimal and octal. A
/// comma ends lld-link's export statement (an error); GNU ld takes commas
/// after the ordinal and between exports.
#[test]
fn module_definition_ordinals_are_read_as_the_reference_reads_them() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (index, (definition, gnu, expected)) in [
        ("EXPORTS\n f1 @ \"3\"\n", false, Some(&["f1@3"][..])),
        ("EXPORTS\n f1 @\n 3\n", false, Some(&["f1@3"])),
        ("EXPORTS\n f1 @", false, Some(&["f1@1"])),
        ("EXPORTS\n f1 @ NONAME\n", false, Some(&["f1@1"])),
        ("EXPORTS\n f1 @ 70000\n", false, Some(&["f1@1"])),
        ("EXPORTS\n f1 @1 @2\n", false, Some(&["f1@2"])),
        ("EXPORTS\n f1 PRIVATE DATA @4\n", false, Some(&["f1@4"])),
        ("EXPORTS\n f1 @70000\n", false, None),
        ("EXPORTS\n f1 NONAME @3\n", false, None),
        ("EXPORTS\n f1 @ \"3\"\n", true, None),
        ("EXPORTS\n f1 @ NONAME\n", true, None),
        ("EXPORTS\n f1 @ 70000\n", true, None),
        ("EXPORTS\n f1, f2\n", false, None),
        ("EXPORTS\n f1 @3, NONAME\n", false, None),
        ("EXPORTS\n f1, f2\n", true, Some(&["f1@1", "f2@2"])),
        ("EXPORTS\n f1,, f2\n", true, Some(&["f1@1", "f2@2"])),
        ("EXPORTS\n f1 @3, NONAME\n", true, Some(&["@3"])),
        ("EXPORTS\n f1 @3,\n", true, Some(&["f1@3"])),
        ("EXPORTS\n f1 , @3\n", true, None),
        ("EXPORTS\n f1 noname\n f2\n", true, Some(&["@1", "f2@2"])),
        ("EXPORTS\n f1 NONAME\n", false, None),
        // GNU ld reads an ordinal as strtoul() does, in C's bases.
        ("EXPORTS\n f1 @0x10\n f2\n", true, Some(&["f2@15", "f1@16"])),
        ("EXPORTS\n f1 @ 010\n", true, Some(&["f1@8"])),
    ]
    .into_iter()
    .enumerate()
    {
        let Some([bald, reference]) =
            definition_exports(&t, &format!("ordinals{index}"), definition, gnu)
        else {
            continue;
        };
        let expected: Option<Vec<String>> =
            expected.map(|names| names.iter().map(|s| s.to_string()).collect());
        assert_eq!(reference, expected, "{definition:?} gnu={gnu}");
        assert_eq!(bald, reference, "{definition:?} gnu={gnu}");
    }
}

/// GNU ld numbers the exports without an ordinal from its table's base: 1,
/// or below the explicit ordinals when the highest exceeds the export
/// count, where lld-link numbers them after the highest.
#[test]
fn gnu_style_implicit_ordinals_fill_from_the_table_base() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    for (index, (definition, expected)) in [
        (
            "EXPORTS\n f1 @10\n f2\n f3\n",
            &["f2@8", "f3@9", "f1@10"][..],
        ),
        ("EXPORTS\n f1 @2\n f2\n f3\n", &["f2@1", "f1@2", "f3@3"]),
        (
            "EXPORTS\n f1 @5\n f2 @1\n f3\n Data\n",
            &["f2@1", "Data@2", "f3@3", "@4", "f1@5"],
        ),
        (
            "EXPORTS\n f1 @3\n f2 @4\n f3\n Data\n",
            &["Data@1", "f3@2", "f1@3", "f2@4"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let Some([bald, reference]) =
            definition_exports(&t, &format!("gnu_ordinals{index}"), definition, true)
        else {
            eprintln!("skipping: x86_64-w64-mingw32-ld unavailable");
            return;
        };
        let expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        assert_eq!(reference.as_ref(), Some(&expected), "{definition:?}");
        assert_eq!(bald, reference, "{definition:?}");
    }
}

/// GNU ld keeps one export per name, target and ordinal, the first of
/// identical ones, and merges each name's into the one whose target sorts
/// first, with the last explicit ordinal and every flag.
#[test]
fn gnu_style_duplicate_exports_merge_as_gnu_ld_merges_them() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let definition = "EXPORTS\n f1 @3\n f1 @4 NONAME\n f2\n f2 DATA\n f3=f2\n f3=f1\n";
    let Some(_) = definition_exports(&t, "gnu_duplicates", definition, true) else {
        eprintln!("skipping: x86_64-w64-mingw32-ld unavailable");
        return;
    };
    // Each export's name, ordinal and RVA.
    let table = |image: &Path| -> Vec<String> {
        let exports = readobj(&["--coff-exports"], image);
        let lines: Vec<&str> = (exports.lines().map(str::trim))
            .filter(|line| {
                ["Ordinal:", "Name:", "RVA:"]
                    .iter()
                    .any(|p| line.starts_with(p))
            })
            .collect();
        lines.chunks(3).map(|row| row.join(" ")).collect()
    };
    let bald = table(&t.path("gnu_duplicates_bald.dll"));
    let ld = table(&t.path("gnu_duplicates_ld.dll"));
    assert_eq!(bald, ld);
    // f1 merged into one export at 4 without a name; f3 is f1.
    assert!(
        ld.iter()
            .any(|row| row.starts_with("Ordinal: 4 Name: RVA:")),
        "{ld:?}"
    );
    let rva = |name: &str| {
        let row = ld
            .iter()
            .find(|row| row.contains(&format!("Name: {name} ")))
            .unwrap();
        row.rsplit(' ').next().unwrap().to_owned()
    };
    assert!(
        ld.iter()
            .any(|row| row.starts_with("Ordinal: 4") && row.ends_with(&rva("f3")))
    );
}

/// GNU ld's export list also keys on the `== name` an export lists (none
/// sorting first), and a name's entries merge into the first: `f1 == zz`
/// beside a plain `f1` lists `f1`, and of `f2 == b` and `f2 == a` the table
/// lists `a`. Bald kept the first written.
#[test]
fn gnu_style_duplicate_exports_keep_the_first_listed_name() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let definition = "EXPORTS\n f1 == zz\n f1\n f2 == b\n f2 == a\n";
    let Some([bald, ld]) = definition_exports(&t, "gnu_listed_names", definition, true) else {
        eprintln!("skipping: x86_64-w64-mingw32-ld unavailable");
        return;
    };
    assert_eq!(ld.as_deref(), Some(&["f1@1", "a@2"].map(str::to_owned)[..]));
    assert_eq!(bald, ld);
}

/// lld-link's `-lldmingw` (as lld's MinGW driver passes it) is no `-l`:
/// it selects MinGW semantics, under which a DLL without exports exports
/// every symbol and a reference to DLL data is auto-imported.
#[test]
fn lldmingw_selects_mingw_semantics() {
    if !tools() || !has("llvm-mc") || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let assemble = |name: &str, source: &str| {
        let path = t.path(&format!("{name}.s"));
        fs::write(&path, source).unwrap();
        let object = t.path(&format!("{name}.obj"));
        run(Command::new("llvm-mc")
            .args(["-triple", "x86_64-w64-windows-gnu", "-filetype=obj", "-o"])
            .arg(&object)
            .arg(&path));
        object
    };
    let functions = assemble(
        "mingw_functions",
        "  .text\n  .globl f1, f2\nf1: ret\nf2: ret\n",
    );
    let user = assemble(
        "mingw_user",
        "  .text\n  .globl entry, _pei386_runtime_relocator\n\
         entry: movl var(%rip), %eax\n  ret\n_pei386_runtime_relocator: ret\n",
    );
    let def = t.path("mingw_data.def");
    fs::write(&def, "LIBRARY data.dll\nEXPORTS\n var DATA\n").unwrap();
    let library = t.path("mingw_data.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&def)
        .arg("-l")
        .arg(&library));
    for flag in ["-lldmingw", "/lldmingw"] {
        let mut tables = Vec::new();
        for (tag, mut command) in [
            ("bald", bald_as_lld_link(t.dir.path())),
            ("lld", reference_lld(Flavor::LldLink)),
        ] {
            let dll = t.path(&format!("mingw_{tag}.dll"));
            run(command
                .args([flag, "/dll", "/noentry", "/nodefaultlib"])
                .arg(format!("/out:{}", dll.display()))
                .arg(&functions));
            tables.push(export_table(&dll));
            let exe = t.path(&format!("mingw_{tag}.exe"));
            let mut command = if tag == "bald" {
                bald_as_lld_link(t.dir.path())
            } else {
                reference_lld(Flavor::LldLink)
            };
            run(command
                .args([flag, "/entry:entry", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", exe.display()))
                .args([&user, &library]));
            let imports = readobj(&["--coff-imports"], &exe);
            assert!(imports.contains("Symbol: var"), "{tag} {flag}: {imports}");
        }
        assert_eq!(tables[0], ["f1@1", "f2@2"], "{flag}");
        assert_eq!(tables[0], tables[1], "{flag}");
    }
}

/// Under -lldmingw, lld-link 23 takes MinGW's entries and subsystems: a
/// DLL enters at `DllMainCRTStartup` (i386 `_DllMainCRTStartup@12`), a
/// program at `mainCRTStartup` with the console subsystem even beside
/// `WinMain`, and i386 needs no SafeSEH. Bald took the MSVC CRT's, so a
/// DLL failed on the undefined `_DllMainCRTStartup`.
#[test]
fn lldmingw_takes_mingw_entries_and_subsystems() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let assemble = |name: &str, triple: &str, source: &str| t.assemble(name, triple, source);
    let x64 = assemble(
        "mingw_entries64",
        "x86_64-w64-windows-gnu",
        "  .text
  .globl DllMainCRTStartup, mainCRTStartup, WinMain, WinMainCRTStartup
         WinMainCRTStartup: ret
WinMain: ret
DllMainCRTStartup: ret
mainCRTStartup: ret
",
    );
    let x86 = assemble(
        "mingw_entries32",
        "i686-w64-windows-gnu",
        "  .text
  .globl _DllMainCRTStartup@12
_DllMainCRTStartup@12: ret $12
",
    );
    for (name, object, dll) in [
        ("dll64", &x64, true),
        ("exe64", &x64, false),
        ("dll32", &x86, true),
    ] {
        let mut headers = Vec::new();
        for (tag, mut command) in [
            ("bald", bald_as_lld_link(t.dir.path())),
            ("lld", reference_lld(Flavor::LldLink)),
        ] {
            let image = t.path(&format!("{name}_{tag}.{}", if dll { "dll" } else { "exe" }));
            if dll {
                command.args(["/dll", "/export:DllMainCRTStartup"]);
            }
            run(command
                .args(["-lldmingw", "/nodefaultlib"])
                .arg(format!("/out:{}", image.display()))
                .arg(object));
            let header = readobj(&["--file-headers"], &image);
            let fields: Vec<String> = header
                .lines()
                .map(str::trim)
                .filter(|line| {
                    line.starts_with("AddressOfEntryPoint:")
                        || line.starts_with("Subsystem:")
                        || line.starts_with("IMAGE_DLL_CHARACTERISTICS_NO_SEH")
                })
                .map(str::to_owned)
                .collect();
            headers.push(fields);
        }
        assert_eq!(headers[0], headers[1], "{name}");
        let entry = &headers[1][0];
        assert_ne!(entry, "AddressOfEntryPoint: 0x0", "{name}");
        if name == "exe64" {
            assert!(
                headers[1].iter().any(|f| f.contains("WINDOWS_CUI")),
                "{headers:?}"
            );
        }
    }
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// Each linker's output and stderr for `args`, run as Bald (as lld-link)
/// and as lld-link 23, in that order; `None` for a failed link.
fn bald_and_lld(t: &P, args: &[OsString]) -> [(Option<String>, String); 2] {
    [
        bald_as_lld_link(t.dir.path()),
        reference_lld(Flavor::LldLink),
    ]
    .map(|mut command| {
        let output = command.args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        (output.status.success().then_some(stdout), stderr)
    })
}

/// lld-link's MinGW mode decorates i386 exports as C names: `/export:sc@4`
/// and the `.drectve` `-export:"sc@4" -export:dv,data` of each i386 MinGW
/// `dllexport` name `_sc@4` and `_dv`, which the export table and import
/// library list as lld-link's do. It also merges a `SAME_SIZE` COMDAT with
/// an `ANY` one (GCC's and clang's typeinfo), which lld-link refuses
/// without `-lldmingw`. Bald refused all three.
#[test]
fn lldmingw_decorates_i386_exports_and_merges_same_size_comdats() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let assemble = |name: &str, triple: &str, source: &str| t.assemble(name, triple, source);
    let exports = assemble(
        "mingw_i386_exports",
        "i686-w64-windows-gnu",
        "  .text\n  .globl _sc@4, _plain\n_sc@4: ret $4\n_plain: ret\n\
           .data\n  .globl _dv\n_dv: .long 5\n\
           .section .drectve,\"yn\"\n  .ascii \" -export:\\\"sc@4\\\" -export:dv,data\"\n",
    );
    let mut results = Vec::new();
    for tag in ["bald", "lld"] {
        let dll = t.path(&format!("mingw_i386_{tag}.dll"));
        let lib = t.path(&format!("mingw_i386_{tag}.lib"));
        let mut command = if tag == "bald" {
            bald_as_lld_link(t.dir.path())
        } else {
            reference_lld(Flavor::LldLink)
        };
        run(command
            .args(["-lldmingw", "/dll", "/noentry", "/machine:x86"])
            .args(["/export:plain", "/export:sc"])
            .arg(format!("/out:{}", dll.display()))
            .arg(format!("/implib:{}", lib.display()))
            .arg(&exports));
        let mut members: Vec<String> = readobj(&[], &lib)
            .lines()
            .map(str::trim)
            .filter(|line| {
                ["Symbol:", "Name type:", "Export name:"]
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
            })
            .map(str::to_owned)
            .collect();
        members.sort();
        results.push((export_table(&dll), members));
    }
    assert_eq!(
        results[0].0,
        ["dv@1", "plain@2", "sc@3", "sc@4@4"],
        "{results:?}"
    );
    assert_eq!(results[0], results[1]);

    let any = assemble(
        "mingw_any",
        "x86_64-w64-windows-gnu",
        "  .section .rdata$sym,\"dr\",discard,sym\n  .globl sym\nsym: .long 1\n\
           .text\n  .globl entry\nentry: movl sym(%rip), %eax\n  addl $41, %eax\n  ret\n",
    );
    let same_size = assemble(
        "mingw_same_size",
        "x86_64-w64-windows-gnu",
        "  .section .rdata$sym,\"dr\",same_size,sym\n  .globl sym\nsym: .long 1\n",
    );
    for mingw in [true, false] {
        let image = t.path(&format!("comdat_{mingw}.exe"));
        let mut args = os(&["/entry:entry", "/subsystem:console", "/nodefaultlib"]);
        if mingw {
            args.push("-lldmingw".into());
        }
        args.push(format!("/out:{}", image.display()).into());
        args.extend([any.clone().into(), same_size.clone().into()]);
        let [bald, lld] = bald_and_lld(&t, &args);
        assert_eq!(bald.0.is_some(), mingw, "{}", bald.1);
        assert_eq!(lld.0.is_some(), mingw, "{}", lld.1);
        if mingw {
            assert_runs_42(&image);
        }
    }
}

/// lld-link's MinGW-only options, which lld's MinGW driver passes for GNU
/// ld's, set what the GNU spellings set: `-kill-at`, `-output-def:`,
/// `-export-all-symbols`, `-exclude-all-symbols`, `-auto-import[:no]`,
/// `-runtime-pseudo-reloc[:no]`, `-stdcall-fixup[:no]` (a decorated
/// reference to an undecorated definition only, as lld-link fixes them),
/// `-lld-allow-duplicate-weak` (no `-l`) and `-wrap:` (which, as lld's,
/// also redirects a reference to the object's own definition). Bald
/// rejected each as an unknown flag.
#[test]
fn lldmingw_takes_lld_link_mingw_options() {
    if !tools() || !has("llvm-mc") || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let assemble = |name: &str, triple: &str, source: &str| t.assemble(name, triple, source);
    let x86 = "i686-w64-windows-gnu";
    let x64 = "x86_64-w64-windows-gnu";
    let stdcall = assemble(
        "mingw_stdcall",
        x86,
        "  .text\n  .globl _sc@4, _plain\n_sc@4: ret $4\n_plain: ret\n\
           .data\n  .globl _dv\n_dv: .long 5\n",
    );
    // DLL exports: the export table, and the `.def` file lld-link writes.
    for flags in [
        &["-kill-at", "-export-all-symbols"][..],
        &["-exclude-all-symbols"],
        &["-export-all-symbols", "-exclude-all-symbols"],
        &["-exclude-all-symbols", "-export-all-symbols"],
    ] {
        let mut outputs = Vec::new();
        for tag in ["bald", "lld"] {
            let dll = t.path(&format!("options_{tag}.dll"));
            let def = t.path(&format!("options_{tag}.def"));
            let mut command = if tag == "bald" {
                bald_as_lld_link(t.dir.path())
            } else {
                reference_lld(Flavor::LldLink)
            };
            run(command
                .args(["-lldmingw", "/dll", "/noentry", "/machine:x86"])
                .args(flags)
                .arg(format!("/out:{}", dll.display()))
                .arg(format!("-output-def:{}", def.display()))
                .arg(&stdcall));
            outputs.push((export_table(&dll), fs::read_to_string(&def).unwrap()));
        }
        assert_eq!(outputs[0], outputs[1], "{flags:?}");
    }
    // Auto-import, and the pseudo-relocation its data reference needs.
    let user = assemble(
        "mingw_import_user",
        x64,
        "  .text\n  .globl entry, _pei386_runtime_relocator\n\
         entry: movl var(%rip), %eax\n  ret\n_pei386_runtime_relocator: ret\n",
    );
    let def = t.path("mingw_import.def");
    fs::write(&def, "LIBRARY data.dll\nEXPORTS\n var DATA\n").unwrap();
    let library = t.path("mingw_import.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&def)
        .arg("-l")
        .arg(&library));
    for (flag, links) in [
        ("-auto-import", true),
        ("-auto-import:no", false),
        ("-runtime-pseudo-reloc", true),
        ("-runtime-pseudo-reloc:no", false),
    ] {
        let image = t.path("import.exe");
        let mut args = os(&["-lldmingw", flag, "/entry:entry", "/nodefaultlib"]);
        args.push(format!("/out:{}", image.display()).into());
        args.extend([user.clone().into(), library.clone().into()]);
        let [bald, lld] = bald_and_lld(&t, &args);
        assert_eq!(lld.0.is_some(), links, "{flag}: {}", lld.1);
        assert_eq!(bald.0.is_some(), links, "{flag}: {}", bald.1);
    }
    // A stdcall or fastcall reference resolves to a cdecl definition, with
    // a warning unless the fixup was asked for; a cdecl reference never
    // resolves to a stdcall definition.
    let definitions = assemble(
        "mingw_cdecl",
        x86,
        "  .text\n  .globl _f, _g@4\n_f: ret\n_g@4: ret $4\n",
    );
    for (reference, links) in [("_f@4", true), ("@f@4", true), ("_g", false)] {
        let user = assemble(
            "mingw_fixup_user",
            x86,
            &format!("  .text\n  .globl _entry\n_entry: call {reference}\n  ret\n"),
        );
        for (flag, warns) in [
            ("", true),
            ("-stdcall-fixup", false),
            ("-stdcall-fixup:no", false),
        ] {
            let links = links && flag != "-stdcall-fixup:no";
            let image = t.path("fixup.exe");
            let mut args = os(&[
                "-lldmingw",
                "/entry:entry",
                "/machine:x86",
                "/subsystem:console",
            ]);
            if !flag.is_empty() {
                args.push(flag.into());
            }
            args.push(format!("/out:{}", image.display()).into());
            args.extend([user.clone().into(), definitions.clone().into()]);
            for (tag, (status, stderr)) in ["bald", "lld"].iter().zip(bald_and_lld(&t, &args)) {
                assert_eq!(
                    status.is_some(),
                    links,
                    "{tag} {reference} {flag}: {stderr}"
                );
                let warned = stderr.contains(&format!("Resolving {reference} by linking to"));
                assert_eq!(warned, links && warns, "{tag} {reference} {flag}: {stderr}");
            }
        }
    }
    // Duplicate weak definitions are allowed (the dash form is no `-l`),
    // and `-wrap:` redirects even the defining object's own call.
    let first = assemble(
        "mingw_weak_first",
        x64,
        "  .section .text$foo,\"xr\"\n  .weak foo\nfoo: movl $2, %eax\n  ret\n\
           .text\n  .globl entry, __wrap_foo\nentry: call foo\n  ret\n\
         __wrap_foo: call __real_foo\n  addl $40, %eax\n  ret\n",
    );
    let second = assemble(
        "mingw_weak_second",
        x64,
        "  .text\n  .weak foo\nfoo: movl $7, %eax\n  ret\n",
    );
    for tag in ["bald", "lld"] {
        let image = t.path(&format!("wrap_{tag}.exe"));
        let mut command = if tag == "bald" {
            bald_as_lld_link(t.dir.path())
        } else {
            reference_lld(Flavor::LldLink)
        };
        run(command
            .args(["-lldmingw", "-lld-allow-duplicate-weak", "-wrap:foo"])
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args([&first, &second]));
        assert_runs_42(&image);
    }
}

/// GNU auto-export includes absolute definitions, with DATA import members.
#[test]
fn gnu_auto_exports_include_absolute_definitions() {
    if !tools() {
        return;
    }
    let t = P::new();
    for (target, machine, reference, prefix) in [
        (
            "x86_64-w64-windows-gnu",
            "i386pep",
            "x86_64-w64-mingw32-ld",
            "",
        ),
        ("i686-w64-windows-gnu", "i386pe", "i686-w64-mingw32-ld", "_"),
    ] {
        if !has(reference) {
            continue;
        }
        let source = t.path("absolute-auto.s");
        let object = t.path("absolute-auto.o");
        fs::write(&source,format!(".globl {prefix}absolute_value\n.set {prefix}absolute_value,0x1234\n.globl {prefix}hidden_absolute\n.set {prefix}hidden_absolute,0x5678\n.text\n.globl {prefix}entry\n{prefix}entry: ret\n")).unwrap();
        run(Command::new("clang")
            .arg(format!("--target={target}"))
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&object));
        let mut exports = Vec::new();
        for (label, linker) in [
            ("bald", bald_executable()),
            ("gnu", PathBuf::from(reference)),
        ] {
            let dll = t.path(&format!("absolute-{label}.dll"));
            let def = t.path(&format!("absolute-{label}.def"));
            let lib = t.path(&format!("absolute-{label}.lib"));
            let mut command = Command::new(linker);
            command
                .args([
                    "-m",
                    machine,
                    "--dll",
                    "--image-base=0x10000000",
                    "--exclude-symbols=hidden_absolute",
                    "-e",
                    "entry",
                ])
                .arg("--output-def")
                .arg(&def)
                .arg("--out-implib")
                .arg(&lib)
                .arg("-o")
                .arg(&dll)
                .arg(&object);
            command.arg("--export-all-symbols");
            run(&mut command);
            let dump = readobj(&["--coff-exports"], &dll);
            assert!(dump.contains("Name: absolute_value"), "{label}: {dump}");
            assert!(!dump.contains("Name: hidden_absolute"), "{dump}");
            let normalized: Vec<_> = dump
                .lines()
                .filter(|line| line.contains("Name: ") || line.contains("RVA: "))
                .map(str::to_owned)
                .collect();
            exports.push(normalized);
            let definition = fs::read_to_string(def).unwrap();
            assert!(
                definition.lines().any(|line| line.split_whitespace().next()
                    == Some("absolute_value")
                    && line.contains("DATA")),
                "{definition}"
            );
        }
        assert_eq!(exports[0], exports[1]);
    }
}
