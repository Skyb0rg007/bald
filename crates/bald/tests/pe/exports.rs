//! Windows PE/COFF export tests.

use bald_test_support_pe::pe::*;
use std::{path::Path, process::Command};

/// `-shared` builds a DLL: bald reads the `/EXPORT:` directives that
/// `__declspec(dllexport)` puts in `.drectve` and synthesizes the export table
/// (names sorted, ordinals assigned, IMAGE_FILE_DLL set). Verified vs lld-link.
#[test]
fn dll_output_exports_declspec_symbols() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc(
        "d.c",
        r#"
__declspec(dllexport) int add(int a,int b){ return a+b; }
__declspec(dllexport) int mul(int a,int b){ return a*b; }
__declspec(dllexport) int counter = 0;
int internal(int x){ return x; }
"#,
    );
    // bald DLL (no CRT, no entry).
    let dll = t.path("d.dll");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&dll)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let exports = |exe: &Path| -> Vec<String> {
        let out = Command::new("llvm-readobj")
            .args(["--coff-exports"])
            .arg(exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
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
    let hdr = Command::new("llvm-readobj")
        .arg("--file-headers")
        .arg(&dll)
        .output()
        .unwrap();
    let hdr = String::from_utf8_lossy(&hdr.stdout);
    assert!(hdr.contains("IMAGE_FILE_DLL"), "DLL characteristic not set");
    assert!(
        !hdr.lines().any(|l| l.contains("ExportTableRVA: 0x0")),
        "export directory not set"
    );

    // lld-link exports the same names in the same order.
    let lld = t.path("d_lld.dll");
    let out = Command::new("lld-link")
        .arg("/dll")
        .arg("/noentry")
        .arg("/nodefaultlib")
        .arg(format!("/out:{}", lld.display()))
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lld-link /dll: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(exports(&dll), exports(&lld), "exports differ from lld-link");
}

/// `/EXPORT:public=internal` gives a DLL consumer a stable public spelling
/// while the export address table points at a differently named COFF
/// definition. The alias must also survive into Bald's generated import
/// library so a second image can bind and call it through the Windows loader.
#[test]
fn dll_export_aliases_resolve_targets_and_feed_import_libraries() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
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
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--out-implib"])
        .arg(&implib)
        .arg("-o")
        .arg(&dll)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let lld = t.path("alias-lld.dll");
    let linked = Command::new("lld-link")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", lld.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let exports = |image: &Path| {
        let output = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let bald_exports = exports(&dll);
    let lld_exports = exports(&lld);
    assert!(bald_exports.contains("Name: answer"), "{bald_exports}");
    assert!(!bald_exports.contains("Name: internal_answer"));
    assert!(lld_exports.contains("Name: answer"), "{lld_exports}");

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "alias_client.c",
        "__declspec(dllimport) int answer(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(answer()); }\n",
    );
    let exe = t.link_bald(
        "alias_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    let imports = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(&exe)
        .output()
        .unwrap();
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(
        imports.contains("alias.dll") && imports.contains("answer"),
        "{imports}"
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// Explicit export ordinals can leave holes in the EAT, while NONAME exports
/// deliberately have no name-table entry and must produce ordinal imports.
/// DATA and PRIVATE also affect generated side outputs without removing the
/// corresponding address from the DLL itself.
#[test]
fn explicit_export_ordinals_noname_and_private_match_lld() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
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
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--out-implib"])
        .arg(&implib)
        .arg("--output-def")
        .arg(&definition)
        .arg("-o")
        .arg(&dll)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let lld = t.path("ordinal_options_lld.dll");
    let lld_implib = t.path("ordinal_options_lld.lib");
    let linked = Command::new("lld-link")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/implib:{}", lld_implib.display()))
        .arg(format!("/out:{}", lld.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let export_identity = |image: &Path| {
        let output = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout)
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

    let read_imports = |library: &Path| {
        let output = Command::new("llvm-readobj")
            .arg("--coff-imports")
            .arg(library)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    for imports in [read_imports(&implib), read_imports(&lld_implib)] {
        assert!(imports.contains("Name type: ordinal"), "{imports}");
        assert!(imports.contains("Symbol: hidden"), "{imports}");
        assert!(imports.contains("Type: data"), "{imports}");
        assert!(imports.contains("Export name: public_data"), "{imports}");
        assert!(!imports.contains("private_fn"), "{imports}");
    }

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "ordinal_client.c",
        "__declspec(dllimport) int hidden(void);\n\
         __declspec(dllimport) extern int public_data;\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(hidden() + public_data); }\n",
    );
    let exe = t.link_bald(
        "ordinal_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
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
            "noname",
            "#pragma comment(linker, \"/export:a,NONAME\")\n\
             int a(void){return 1;}\n",
            "NONAME export requires an explicit ordinal",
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
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--dll", "-o"])
            .arg(t.path(&format!("bad_export_{tag}.dll")))
            .arg(&object)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{tag} unexpectedly linked");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{tag}: {stderr}");
    }
}

/// An EAT entry that points at a string inside the export directory is a PE
/// forwarder. No local definition exists: the Windows loader follows the
/// `DLL.symbol` destination, while consumers still import the public name from
/// this DLL and generated definition files preserve the forwarding contract.
#[test]
fn forwarded_exports_match_lld_and_bind_through_the_loader() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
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
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--out-implib"])
        .arg(&implib)
        .arg("--output-def")
        .arg(&definition)
        .arg("-o")
        .arg(&dll)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let lld = t.path("forwarder_lld.dll");
    let linked = Command::new("lld-link")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", lld.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&dll, &lld] {
        let exports = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        assert!(exports.status.success());
        let exports = String::from_utf8_lossy(&exports.stdout);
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

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "forwarder_client.c",
        "__declspec(dllimport) unsigned long __stdcall forwarded(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(forwarded() != 0 ? 42 : 41); }\n",
    );
    let exe = t.link_bald(
        "forwarder_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// A local target named only by `/EXPORT:public=target` is live even without
/// a relocation. If it resides in an archive, that directive must pull the
/// member before the export table resolves the alias.
#[test]
fn local_export_aliases_pull_archive_members() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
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
    let library = t.path("archive_export.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(&member)
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );

    let dll = t.path("archive_export.dll");
    let implib = t.path("archive_export_import.lib");
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--out-implib"])
        .arg(&implib)
        .arg("-o")
        .arg(&dll)
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let lld = t.path("archive_export_lld.dll");
    let linked = Command::new("lld-link")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", lld.display()))
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&dll, &lld] {
        let exports = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        let exports = String::from_utf8_lossy(&exports.stdout);
        assert!(exports.contains("Name: public_answer"), "{exports}");
    }

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "archive_export_client.c",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ ExitProcess(public_answer()); }\n",
    );
    let exe = t.link_bald(
        "archive_export_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// Direct linker arguments use the same export grammar and liveness rules as
/// `.drectve`: a local alias pulls its otherwise-unreferenced archive member,
/// while a forwarder creates no local undefined symbol. The generated import
/// library must bind both forms for a real consumer.
#[test]
fn command_line_exports_match_lld_and_pull_archive_members() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc("command_export_root.c", "int root_marker = 1;\n");
    let member = t.cc(
        "command_export_member.c",
        "int archive_answer(void){ return 42; }\n",
    );
    let library = t.path("command_export.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(&member)
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );

    let local_export = "/EXPORT:public_answer=archive_answer,@9";
    let forwarded_export = "/export:process_id=KERNEL32.GetCurrentProcessId";
    let dll = t.path("command_export.dll");
    let implib = t.path("command_export_import.lib");
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--out-implib"])
        .arg(&implib)
        .args([local_export, forwarded_export, "-o"])
        .arg(&dll)
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let lld = t.path("command_export_lld.dll");
    let linked = Command::new("lld-link")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .args([local_export, forwarded_export])
        .arg(format!("/out:{}", lld.display()))
        .args([&root, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&dll, &lld] {
        let exports = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        assert!(exports.status.success());
        let exports = String::from_utf8_lossy(&exports.stdout);
        assert!(exports.contains("Ordinal: 9"), "{exports}");
        assert!(exports.contains("Name: public_answer"), "{exports}");
        assert!(exports.contains("Name: process_id"), "{exports}");
        assert!(
            exports.contains("ForwardedTo: KERNEL32.GetCurrentProcessId"),
            "{exports}"
        );
    }

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "command_export_client.c",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) unsigned long __stdcall process_id(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){\n\
             ExitProcess(public_answer() == 42 && process_id() != 0 ? 42 : 41);\n\
         }\n",
    );
    let exe = t.link_bald(
        "command_export_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// A module-definition file is a PE control input, not an object. It may
/// appear before an archive, contributes the same export roots and forwarders
/// as `/EXPORT:`, and supplies the DLL name recorded in the import library.
#[test]
fn module_definition_exports_match_lld_and_bind_at_runtime() {
    if !tools()
        || Command::new("llvm-lib").arg("--version").output().is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let member = t.cc(
        "definition_export_member.c",
        "int definition_answer(void){ return 42; }\n",
    );
    let library = t.path("definition_export.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", library.display()))
        .arg(&member)
        .output()
        .unwrap();
    assert!(
        archived.status.success(),
        "llvm-lib: {}",
        String::from_utf8_lossy(&archived.stderr)
    );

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
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--dll",
            "--image-base=0x180000000",
            "--stack=0x500000,0xa000",
            "--heap=0x600000,0xb000",
            "--major-image-version=2",
            "--minor-image-version=3",
            "--out-implib",
        ])
        .arg(&implib)
        .arg("-o")
        .arg(&dll)
        .arg(format!("/DeF:{}", definition.display()))
        .arg(&library)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let lld = t.path("definition_export_lld.dll");
    let linked = Command::new("lld-link")
        .args([
            "/dll",
            "/noentry",
            "/nodefaultlib",
            "/base:0x180000000",
            "/stack:0x500000,0xa000",
            "/heap:0x600000,0xb000",
            "/version:2.3",
        ])
        .arg(format!("/out:{}", lld.display()))
        .arg(format!("/def:{}", definition.display()))
        .arg(&library)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&dll, &lld] {
        let exports = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        assert!(exports.status.success());
        let exports = String::from_utf8_lossy(&exports.stdout);
        assert!(exports.contains("Ordinal: 9"), "{exports}");
        assert!(exports.contains("Name: public_answer"), "{exports}");
        assert!(exports.contains("Name: process_id"), "{exports}");
        assert!(
            exports.contains("ForwardedTo: KERNEL32.GetCurrentProcessId"),
            "{exports}"
        );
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
            u64::from_str_radix(
                header_field(image, "ImageBase").trim_start_matches("0x"),
                16
            )
            .unwrap(),
            0x1a0000000,
            "{} image base",
            image.display()
        );
    }
    let import_bytes = std::fs::read(&implib).unwrap();
    assert!(
        import_bytes
            .windows(b"declared.dll\0".len())
            .any(|window| window == b"declared.dll\0"),
        "the definition's LIBRARY name did not reach the import library"
    );

    // A forwarder-only definition has no object from which to infer a target.
    // `/DEF:` itself must still select PE, with AMD64 as the established
    // object-free default.
    let forward_definition = t.path("forward_only.input");
    std::fs::write(
        &forward_definition,
        "LIBRARY forward_only.dll\nEXPORTS tick=KERNEL32.GetTickCount\n",
    )
    .unwrap();
    let forward_dll = t.path("forward_only.dll");
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "-o"])
        .arg(&forward_dll)
        .arg(format!("/DEF:{}", forward_definition.display()))
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "forward-only bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let exports = Command::new("llvm-readobj")
        .arg("--coff-exports")
        .arg(&forward_dll)
        .output()
        .unwrap();
    assert!(
        exports.status.success(),
        "{}: {}",
        forward_dll.display(),
        String::from_utf8_lossy(&exports.stderr)
    );
    let exports = String::from_utf8_lossy(&exports.stdout);
    assert!(exports.contains("Name: tick"), "{exports}");
    assert!(
        exports.contains("ForwardedTo: KERNEL32.GetTickCount"),
        "{exports}"
    );

    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "definition_export_client.c",
        "__declspec(dllimport) int public_answer(void);\n\
         __declspec(dllimport) unsigned long __stdcall process_id(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void){\n\
             ExitProcess(public_answer() == 42 && process_id() != 0 ? 42 : 41);\n\
         }\n",
    );
    // The consumer loads the definition's logical DLL name, independently of
    // the physical output path used above.
    std::fs::copy(&dll, t.path("declared.dll")).unwrap();
    let exe = t.link_bald(
        "definition_export_client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    if let Some(mut command) = pe_command(&exe) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// `/EXPORT` is a PE image feature, not a DLL-only feature. Executables may
/// expose an export directory without acquiring IMAGE_FILE_DLL semantics.
#[test]
fn pe_executables_honor_export_directives() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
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
    let lld = t.path("exe_export_lld.exe");
    let linked = Command::new("lld-link")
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
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    for image in [&bald, &lld] {
        let exports = Command::new("llvm-readobj")
            .arg("--coff-exports")
            .arg(image)
            .output()
            .unwrap();
        let exports = String::from_utf8_lossy(&exports.stdout);
        assert!(exports.contains("Name: executable_api"), "{exports}");
        let headers = Command::new("llvm-readobj")
            .arg("--file-headers")
            .arg(image)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&headers.stdout).contains("IMAGE_FILE_DLL"));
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
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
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
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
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
