//! Round-34 audit (IMPLIB) of the import libraries and `-output-def`
//! files bald's lld-link personality produces, against LLD 23's lld-link.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald_as_lld_link, tools};
use std::path::Path;

/// Run bald as `lld-link` in the test directory with `args`; it must succeed.
fn lld_link(t: &P, args: &[&str]) {
    let output =
        bald_as_lld_link(t.dir.path()).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().unwrap();
    assert!(output.status.success(), "bald lld-link failed: {}", String::from_utf8_lossy(&output.stderr));
}

/// The `(symbol, DLL)` names of every short-import member of an archive.
fn short_imports(archive: &Path) -> Vec<(String, String)> {
    let data = std::fs::read(archive).unwrap();
    assert!(data.starts_with(b"!<arch>\n"));
    let mut out = Vec::new();
    let mut at = 8;
    while at + 60 <= data.len() {
        let size: usize = std::str::from_utf8(&data[at + 48..at + 58]).unwrap().trim().parse().unwrap();
        let body = &data[at + 60..at + 60 + size];
        if body.len() > 20 && body.starts_with(&[0, 0, 0xff, 0xff]) {
            let mut strings = body[20..].split(|&b| b == 0).map(|s| String::from_utf8_lossy(s).into_owned());
            out.push((strings.next().unwrap(), strings.next().unwrap()));
        }
        at += 60 + size + (size & 1);
    }
    out
}

/// Severity: wrong-output (the import library names the wrong DLL; a
/// program linked against it fails to load). Reference: lld-link 23's
/// definition-only mode (`/def:` and no inputs, also what llvm-lib `/def:`
/// does) names the DLL by `getImportName(asLib=true)`: the `.def`'s
/// `LIBRARY`/`NAME` (with `.dll` added when it has no extension), else
/// the `/out:` file name with its extension replaced by `.dll`. Repro:
/// `printf 'LIBRARY zz.dll\nEXPORTS\n f1\n' > q.def; lld-link /def:q.def
/// /machine:x64 /out:other.lib` -> LLD 23: every member names `zz.dll`
/// (`__IMPORT_DESCRIPTOR_zz`); bald: `other.lib` (`__IMPORT_DESCRIPTOR_other`).
/// Without `LIBRARY`, `/out:o3.lib` -> LLD `o3.dll`, bald `o3.lib`; with
/// `/out:pa.dll` and `LIBRARY p.dll` -> LLD `p.dll`, bald `pa.dll`.
/// Offending code: `run` in crates/bald-pe-driver-entry/src/import_only.rs
/// (`name` is the output's file name verbatim; the parsed definitions'
/// `name` is never consulted).
#[test]
fn a34_implib_01_definition_only_import_library_names_the_definitions_dll() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("q.def"), "LIBRARY zz.dll\nEXPORTS\n f1\n").unwrap();
    lld_link(&t, &["/def:q.def", "/machine:x64", "/out:other.lib"]);
    assert_eq!(short_imports(&t.path("other.lib")), [("f1".to_owned(), "zz.dll".to_owned())], "LIBRARY zz.dll");

    std::fs::write(t.path("n.def"), "EXPORTS\n g1\n").unwrap();
    lld_link(&t, &["/def:n.def", "/machine:x64", "/out:o3.lib"]);
    assert_eq!(short_imports(&t.path("o3.lib")), [("g1".to_owned(), "o3.dll".to_owned())], "no LIBRARY");
}

/// Severity: wrong-output (`-output-def` marks a function DATA, so tools
/// that rebuild an import library from it give the function no thunk).
/// Reference: lld-link 23's `writeDefFile` writes ` DATA` exactly when the
/// export's symbol is defined in a chunk whose output section is not
/// executable; the `.def` `DATA` keyword does not enter into it. Repro:
/// `int fn(void){return 1;} int var1 = 5;` and `printf 'EXPORTS\n var1\n
/// fn DATA\n' > x.def; lld-link /dll /noentry x.obj /def:x.def
/// /output-def:o.def` -> LLD 23: `fn @1` and `var1 @2 DATA`; bald:
/// `fn @1 DATA`. Same for i386 (`dstd DATA` naming a stdcall function).
/// Offending code: `lld_link_definition_file` in
/// crates/bald-pe-implib/src/lib.rs, which tests `ExportSymbol::is_data`
/// (the DATA keyword or-ed with the data inference of `exported_symbols`
/// in crates/bald-pe-image-metadata/src/metadata.rs) instead of the
/// symbol's section.
#[test]
fn a34_implib_02_lld_output_def_marks_data_by_section_not_keyword() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc("x.c", "int fn(void){return 1;}\nint var1 = 5;\n");
    std::fs::write(t.path("x.def"), "EXPORTS\n var1\n fn DATA\n").unwrap();
    let object = object.display().to_string();
    lld_link(&t, &["/dll", "/noentry", &object, "/def:x.def", "/out:x.dll", "/output-def:o.def"]);
    assert_eq!(std::fs::read_to_string(t.path("o.def")).unwrap(), "EXPORTS\n    fn @1\n    var1 @2 DATA\n");
}

/// Severity: wrong-output (build behavior: an unchanged import library is
/// rewritten on every incremental relink, so restat-aware build systems
/// relink every dependent of the DLL). Reference: lld-link 23's
/// `createImportLibrary` writes an incremental link's (`/debug`, which
/// enables `/incremental`) import library to a temporary file and replaces
/// the existing one only when the bytes differ, as link.exe does, so its
/// modification time is kept. Repro: `lld-link /dll /noentry /debug a.obj
/// /out:x.dll` twice, a second apart -> LLD 23: `x.lib`'s mtime unchanged;
/// bald: updated. Offending code: the `out_implib` write in
/// crates/bald-pe-driver-finish/src/lib.rs (`write_artifact` regardless of
/// the existing file's contents).
#[test]
fn a34_implib_07_incremental_relink_keeps_an_unchanged_import_library() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc("a.c", "__declspec(dllexport) int f1(int x){return x+1;}\n");
    let object = object.display().to_string();
    let args = ["/dll", "/noentry", "/debug", &object, "/out:x.dll"];
    lld_link(&t, &args);
    let before = std::fs::metadata(t.path("x.lib")).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    lld_link(&t, &args);
    let after = std::fs::metadata(t.path("x.lib")).unwrap().modified().unwrap();
    assert_eq!(before, after, "the unchanged import library was rewritten");
}
