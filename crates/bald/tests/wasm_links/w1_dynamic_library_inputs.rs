//! Shared libraries as link inputs: search, needed and runtime-path
//! metadata, static/dynamic selection, archive precedence, signature checks
//! and malformed metadata.

use crate::harness::{W, argv, dependency_names, execute_with, os};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::ffi::OsString;
use std::path::PathBuf;

const BALD: Linker = Linker::Bald;

/// `name`, a shared library of `source` linked by the reference wasm-ld.
fn make_dso(t: &W, source: &str, name: &str) -> PathBuf {
    let obj = t.obj(&name.replace('.', "_"), source, &["-fPIC", "-fvisibility=default"]);
    let linked = t.link(&[obj], &["--shared", "--export=__wasm_call_ctors"], Linker::Lld);
    let out = t.path(name);
    std::fs::copy(linked, &out).unwrap();
    out
}

fn provider(t: &W, source: &str) -> PathBuf {
    make_dso(t, source, "libprovider.so")
}

#[test]
fn shared_library_inputs_and_search() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x*2;}");
    let source = t.obj("dependent", "extern int callback(int); int result(void){return callback(21);}", &["-fPIC"]);
    let search = format!("-L{}", t.path("").display());
    for inputs in [
        argv(&[&source, &provider]),
        argv(&[&source, &provider, &provider]),
        argv(&[&source, &search, &"-lprovider"]),
        argv(&[&source, &search, &"-l:libprovider.so"]),
    ] {
        let out = t.link(&inputs, &["--shared", "--export=result"], BALD);
        assert_eq!(dependency_names(&out, 2), ["libprovider.so"], "{inputs:?}");
        assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]));
    }
}

#[test]
fn runtime_search_path_metadata() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("paths", "int result(void){return 42;}", &["-fPIC"]);
    for mode in ["--shared", "--pie"] {
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            let flags = [
                mode,
                "--rpath=$ORIGIN/../lib",
                "-rpath",
                "/one:/two",
                "--rpath=",
                "--rpath=lib space/λ",
                "--rpath=$ORIGIN/../lib",
                "--strip-all",
            ];
            let out = t.link(&[&input], &flags, BALD);
            assert_eq!(dependency_names(&out, 5), ["$ORIGIN/../lib", "/one:/two", "", "lib space/λ", "$ORIGIN/../lib"]);
            assert!(dependency_names(&out, 2).is_empty());
        }
    }
    let out = t.link(&[&obj], &["--pie"], BALD);
    assert!(dependency_names(&out, 5).is_empty());
    let p = t.run(BALD, &["--rpath"]);
    assert!(!p.ok());
    assert!(p.stderr.contains("missing value"), "{}", p.stderr);
}

#[test]
fn static_dynamic_library_selection() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x*2;}");
    let source = t.obj("selection", "extern int callback(int); int result(void){return callback(21);}", &["-fPIC"]);
    let fallback = t.obj("selection_fallback", "int callback(int x){return 42;}", &["-fPIC"]);
    let archive = t.ar("rcs", "libprovider.a", &[fallback]);
    let search = format!("-L{}", t.path("").display());
    let provider_arg = provider.display().to_string();
    let needed = Some(vec!["libprovider.so"]);
    let cases: [(Vec<&str>, Option<Vec<&str>>); 7] = [
        (vec!["-Bstatic", "-lprovider"], Some(vec![])),
        (vec!["-Bstatic", "-Bdynamic", "-lprovider"], needed.clone()),
        (vec!["-Bdynamic", "-lprovider", "-Bstatic"], needed.clone()),
        (vec!["-Bstatic", "-l:libprovider.so"], None),
        (vec!["-static", &provider_arg], None),
        (vec!["-Bstatic", "-Bdynamic", &provider_arg], needed.clone()),
        (vec!["-Bdynamic", "-l:libprovider.a"], Some(vec![])),
    ];
    for linker in LINKERS {
        for mode in ["--shared", "--pie"] {
            for (flags, needed) in &cases {
                let Some(needed) = needed else {
                    // Like ELF linkers, wasm-ld rejects a shared object
                    // named in a static link mode.
                    let out = t.path("static.wasm");
                    std::fs::write(&out, b"previous").unwrap();
                    let mut args = os(&["--no-entry", mode, "--export=result", &search]);
                    args.extend(os(flags));
                    args.extend(argv(&[&source, &"-o", &out]));
                    let p = t.run(linker, &args);
                    assert!(!p.ok(), "{linker:?} {flags:?}");
                    assert!(p.stderr.contains("attempted static link of dynamic object"), "{}", p.stderr);
                    assert!(p.stderr.contains("libprovider.so"), "{}", p.stderr);
                    assert_eq!(std::fs::read(&out).unwrap(), b"previous");
                    continue;
                };
                let mut args: Vec<OsString> = os(&[mode, "--export=result", "--export=__wasm_call_ctors", &search]);
                args.extend(os(flags));
                args.push(source.clone().into());
                let out = t.link(&args, &[], linker);
                assert_eq!(dependency_names(&out, 2), *needed, "{linker:?} {mode} {flags:?}");
                assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]), "{linker:?} {mode} {flags:?}");
            }
        }
    }
    std::fs::remove_file(archive).unwrap();
    let p = t.run(BALD, &argv(&[&"--shared", &search, &"-Bstatic", &"-lprovider", &source]));
    assert!(!p.ok());
    assert!(p.stderr.contains("cannot find library provider"), "{}", p.stderr);
}

#[test]
fn shared_provider_prevents_archive_extraction() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x*2;}");
    let source = t.obj("dependent", "extern int callback(int); int result(void){return callback(21);}", &["-fPIC"]);
    let fallback = t.obj("fallback", "int callback(int x){return 99;}", &["-fPIC"]);
    let archive = t.ar("rcs", "fallback.a", std::slice::from_ref(&fallback));
    let out = t.link(&[&source, &provider, &archive], &["--shared", "--export=result"], BALD);
    assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]));
    let out = t.link(&[&source, &provider, &fallback], &["--shared", "--export=result"], BALD);
    assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([99, 99]));
}

#[test]
fn shared_signature_check_override() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x;}");
    let obj = t.obj("sigcheck", "extern int callback(void); int result(void){return callback();}", &["-fPIC"]);
    let imports = "{env:{callback:()=>42,memory:new WebAssembly.Memory({initial:4}),__memory_base:0,__table_base:0,\
        __stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},200000),\
        __indirect_function_table:new WebAssembly.Table({initial:16,element:'anyfunc'})}}";
    for linker in LINKERS {
        let out = t.link(&[&obj, &provider], &["--shared", "--export=result", "--no-shlib-sigcheck"], linker);
        assert_eq!(execute_with(&out, "e.result()", imports), json!(42), "{linker:?}");
    }
}

#[test]
fn shared_interface_mismatches_preserve_output() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x;} int data=42;");
    let out = t.path("kept.wasm");
    std::fs::write(&out, b"previous").unwrap();
    for (declaration, expression) in
        [("extern int callback(void);", "callback()"), ("extern int data(void);", "data()")]
    {
        let obj = t.obj("bad_interface", &format!("{declaration}int result(void){{return {expression};}}"), &["-fPIC"]);
        let p = t.run(BALD, &argv(&[&"--shared", &"--export=result", &obj, &provider, &"-o", &out]));
        assert!(!p.ok());
        assert!(p.stderr.contains("symbol type mismatch"), "{}", p.stderr);
        assert_eq!(std::fs::read(&out).unwrap(), b"previous");
    }
    let obj = t.obj("wide_interface", "int result(void){return 42;}", &["--target=wasm64", "-fPIC"]);
    let p = t.run(BALD, &argv(&[&"-mwasm64", &"--shared", &"--export=result", &obj, &provider, &"-o", &out]));
    assert!(!p.ok());
    assert!(p.stderr.contains("memory width mismatch"), "{}", p.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), b"previous");
}

/// Non-PIC links are static unless `-Bdynamic` says otherwise, as in
/// wasm-ld 20+.
#[test]
fn malformed_shared_metadata_and_unsupported_modes() {
    let Some(t) = W::new() else { return };
    let provider = provider(&t, "int callback(int x){return x;}");
    let obj = t.obj("dependent", "extern int callback(int); int result(void){return callback(42);}", &["-fPIC"]);
    for flags in [&[][..], &["-r"], &["-r", "-Bdynamic"]] {
        let mut args = os(&["--no-entry"]);
        args.extend(os(flags));
        args.extend(argv(&[&obj, &provider, &"-o", &t.path("bad.wasm")]));
        let p = t.run(BALD, &args);
        assert!(!p.ok(), "{flags:?}");
        assert!(p.stderr.contains("attempted static link of dynamic object"), "{}", p.stderr);
    }
    for linker in LINKERS {
        t.run_ok(linker, &argv(&[&"--no-entry", &"-Bdynamic", &obj, &provider, &"-o", &t.path("dynamic.wasm")]));
    }
    let data = std::fs::read(&provider).unwrap();
    let bad = t.path("malformed.so");
    for length in [10, 20, data.len() - 1] {
        std::fs::write(&bad, &data[..length]).unwrap();
        let p = t.run(BALD, &argv(&[&"--shared", &obj, &bad, &"-o", &t.path("bad.wasm")]));
        assert!(!p.ok(), "{length}");
        assert!(!p.stderr.contains("panicked"), "{}", p.stderr);
    }
}
