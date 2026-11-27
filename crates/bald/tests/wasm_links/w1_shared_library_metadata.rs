//! Shared-library `dylink.0` metadata, table sizes, weak-import flags,
//! undefined-symbol policies and memory limits, against wasm-ld.

use crate::harness::{IMPORT_DYNAMIC, W, argv, dylink_import_flags, dylink_memory_info, memory_limits, node, os};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::PathBuf;

const BALD: Linker = Linker::Bald;
const PIC: &[&str] = &["-fPIC", "-fvisibility=default"];

/// A called function whose address comes from a GOT.func import needs no
/// slot in the module's own table, nor in `dylink.0`'s table size.
#[test]
fn shared_table_leaves_out_functions_the_loader_serves() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "got_func_called",
        "int ext_fn(int); static int local_fn(int x){return x;} typedef int (*fp)(int); \
         fp get_ext(void){return ext_fn;} fp get_local(void){return local_fn;} int call(int x){return ext_fn(x)+get_ext()(x);}",
        PIC,
    );
    let sizes = LINKERS.map(|linker| dylink_memory_info(&t.link(&[&obj], &["--shared", IMPORT_DYNAMIC], linker))[2]);
    assert_eq!(sizes, [1, 1]);
}

/// PIC data takes an exported definition's address from its GOT.func
/// import, so only the hidden function needs a table slot.
#[test]
fn shared_table_leaves_out_exported_functions_data_points_to() {
    let Some(t) = W::new() else { return };
    let source = "int ext_fn(int x){return x+1;} static int local_fn(int x){return x;} typedef int (*fp)(int); \
        fp table[]={ext_fn,local_fn}; int call(int i,int x){return table[i](x);}";
    for wide in [false, true] {
        let flags = if wide { [PIC, &["--target=wasm64"]].concat() } else { PIC.to_vec() };
        let obj = t.obj(&format!("got_func_data_{wide}"), source, &flags);
        let link: &[&str] = if wide { &["--shared", "-mwasm64"] } else { &["--shared"] };
        let sizes = LINKERS.map(|linker| dylink_memory_info(&t.link(&[&obj], link, linker))[2]);
        assert_eq!(sizes, [1, 1], "{wide}");
    }
}

/// As in wasm-ld, a library defines its names where it is among the
/// inputs: a reference met before it extracts an archive member that comes
/// before it too, and the member's own references extract theirs; after the
/// library, the name binds to it.
#[test]
fn archive_members_before_a_library_are_extracted() {
    let Some(t) = W::new() else { return };
    let library = t.path("libprovides.so");
    let provides = t.obj("provides", "int foo(int x){return x+1;} int bar(int x){return x+5;}", PIC);
    t.run_ok(Linker::Lld, &argv(&[&"--shared", &provides, &"-o", &library]));
    let archive = t.ar(
        "rcs",
        "provides.a",
        &[
            t.obj("provides_foo", "int bar(int); int foo(int x){return bar(x)+2;}", PIC),
            t.obj("provides_bar", "int bar(int x){return x*3;}", PIC),
        ],
    );
    let used = t.obj("provides_use", "int foo(int); int run(int x){return foo(x);}", PIC);
    let js = "console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(\
        require('fs').readFileSync(process.argv[1]))).map(i=>i.module+'.'+i.name).sort()))";
    for order in [
        [&used, &archive, &library],
        [&archive, &used, &library],
        [&used, &library, &archive],
        [&library, &used, &archive],
        [&library, &archive, &used],
    ] {
        let results = LINKERS.map(|linker| {
            let why = t.path("provides.tsv");
            let flag = format!("--why-extract={}", why.display());
            let out = t.link(&order, &["--shared", "--export=run", &flag], linker);
            let mut lines: Vec<String> = std::fs::read_to_string(&why).unwrap().lines().map(str::to_owned).collect();
            lines.sort();
            (lines, node(&[], js, &[&out]))
        });
        assert_eq!(results[0], results[1], "{order:?}");
        let library_at = order.iter().position(|p| *p == &library).unwrap();
        assert_eq!(results[0].0.len(), if library_at == 2 { 3 } else { 1 }, "{order:?}");
    }
}

#[test]
fn shared_library_lto() {
    let Some(t) = W::new() else { return };
    for mode in ["-flto", "-flto=thin"] {
        let obj =
            t.obj("lto_side", "int value=42; int *p=&value; int result(void){return *p;}", &[PIC, &[mode]].concat());
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            let out = t.link(&[&input], &["--shared", "--export=__wasm_call_ctors", "--export=result"], BALD);
            assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]), "{mode}");
        }
    }
}

#[test]
fn shared_weak_imports_run_and_are_marked_weak_and_undefined() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "weak_side",
        "__attribute__((weak)) extern int missing_data; __attribute__((weak)) extern int missing_function(void); \
         int result(void){return !&missing_data && !missing_function ? 42 : 0;}",
        PIC,
    );
    for linker in LINKERS {
        let out = t.link(&[&obj], &["--shared", "--export=__wasm_call_ctors", "--export=result"], linker);
        assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]));
        let flags = dylink_import_flags(&out);
        for field in ["missing_data", "missing_function"] {
            assert_eq!(flags[&("env".to_owned(), field.to_owned())] & 0x11, 0x11, "{linker:?} {field}");
        }
    }
}

#[test]
fn shared_weak_import_preserves_explicit_name_flags() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "weak_named_info",
        "__attribute__((weak,import_module(\"custom\"),import_name(\"renamed\"))) extern int f(void);\
         int result(void){return f ? f() : 0;}",
        &["-fPIC"],
    );
    let results = LINKERS.map(|linker| dylink_import_flags(&t.link(&[&obj], &["--shared", "--export=result"], linker)));
    assert_eq!(results[0], results[1]);
    assert_eq!(
        results[0].clone().into_iter().collect::<Vec<_>>(),
        [(("custom".to_owned(), "renamed".to_owned()), 0x51)]
    );
}

/// As in wasm-ld, a strong reference in any input makes a missing symbol
/// strong, so `dylink.0` marks no import of it weak, whichever input's
/// reference comes first.
#[test]
fn shared_strong_reference_drops_weak_import_info() {
    let Some(t) = W::new() else { return };
    let weak = t.obj(
        "weak_info_weak",
        "__attribute__((weak)) extern int f(void); __attribute__((weak)) extern int d;\
         int w(void){return (f?f():0)+(&d?d:0);}",
        &["-fPIC"],
    );
    let strong = t.obj("weak_info_strong", "extern int f(void); extern int d; int s(void){return f()+d;}", &["-fPIC"]);
    for inputs in [vec![&weak, &strong], vec![&strong, &weak], vec![&weak]] {
        let results = LINKERS.map(|linker| {
            let out = t.link(&inputs, &["--shared", IMPORT_DYNAMIC, "--export=w", "--export=s"], linker);
            dylink_import_flags(&out).into_iter().filter(|(_, f)| f & 1 != 0).map(|(k, _)| k).collect::<BTreeSet<_>>()
        });
        assert_eq!(results[0], results[1], "{inputs:?}");
        assert_eq!(!results[0].is_empty(), inputs.len() == 1, "{inputs:?}");
    }
}

#[test]
fn shared_library_memory64() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "wide_side",
        "extern int external; static int value=32; int *p=&value; int result(void){return *p+external;}",
        &["--target=wasm64", "-fPIC", "-fvisibility=default"],
    );
    for linker in LINKERS {
        let flags = ["-mwasm64", "--shared", IMPORT_DYNAMIC, "--export=__wasm_call_ctors", "--export=result"];
        let out = t.link(&[&obj], &flags, linker);
        assert_eq!(t.shared_execute(&out, "[a.result(),b.result()]", "{}", true, 0), json!([42, 42]), "{linker:?}");
    }
}

/// wasm-ld reports undefined symbols in `--shared` and `--pie` links under
/// the usual policies; only import-dynamic asks the loader.
#[test]
fn pic_links_report_undefined_symbols() {
    let Some(t) = W::new() else { return };
    let both = t.obj(
        "pic_undefined",
        "extern int callback(int); extern int external; int result(void){return callback(16)+external;}",
        &["-fPIC"],
    );
    let function =
        t.obj("pic_undefined_function", "extern int callback(int); int result(void){return callback(21);}", &["-fPIC"]);
    let data = t.obj("pic_undefined_data", "extern int external; int result(void){return external;}", &["-fPIC"]);
    let weak = t.obj(
        "pic_undefined_weak",
        "extern int callback(int) __attribute__((weak)); extern int external __attribute__((weak));\
         int result(void){return (callback?callback(16):0)+(&external?external:0);}",
        &["-fPIC"],
    );
    let listed = t.path("pic-undefined.txt");
    std::fs::write(&listed, "callback\nexternal\n").unwrap();
    let allow_file = format!("--allow-undefined-file={}", listed.display());
    let cases: [(&PathBuf, Vec<&str>, bool, bool); 15] = [
        (&function, vec![], false, false),
        (&data, vec![], false, false),
        (&both, vec!["--unresolved-symbols=report-all"], false, false),
        (&both, vec!["--error-unresolved-symbols"], false, false),
        (&data, vec!["--import-undefined"], false, false),
        (&function, vec!["--import-undefined"], true, false),
        (&weak, vec![], true, false),
        (&both, vec![IMPORT_DYNAMIC], true, false),
        (&both, vec!["--allow-undefined"], true, false),
        (&both, vec!["--unresolved-symbols=ignore-all"], true, false),
        (&both, vec![&allow_file], true, false),
        (&both, vec!["--warn-unresolved-symbols"], true, true),
        (&data, vec!["--warn-unresolved-symbols", "--import-undefined"], true, true),
        (&function, vec!["--warn-unresolved-symbols", "--import-undefined"], true, false),
        (&both, vec!["--warn-unresolved-symbols", IMPORT_DYNAMIC], true, false),
    ];
    for mode in ["--shared", "--pie"] {
        for linker in LINKERS {
            for (obj, flags, success, warning) in &cases {
                let out = t.path("pic-undefined.wasm");
                std::fs::write(&out, b"previous").unwrap();
                let mut args = os(&["--no-entry", mode, "--export=result"]);
                args.extend(os(flags));
                args.extend(argv(&[obj, &"-o", &out]));
                let result = t.run(linker, &args);
                let case = format!("{mode} {linker:?} {obj:?} {flags:?} {}", result.stderr);
                assert_eq!(result.ok(), *success, "{case}");
                assert_eq!(result.stderr.contains("undefined symbol:"), *warning || !success, "{case}");
                if !success {
                    assert_eq!(std::fs::read(&out).unwrap(), b"previous", "{case}");
                }
                if linker == BALD {
                    assert_eq!(result.stderr.contains(IMPORT_DYNAMIC), !success, "{case}");
                }
            }
            for (obj, flags) in [(&both, IMPORT_DYNAMIC), (&weak, ""), (&function, "--import-undefined")] {
                let mut all = vec![mode];
                if mode == "--pie" {
                    all.push("--import-memory");
                }
                all.extend(["--export=result", "--export=__wasm_call_ctors"]);
                all.extend([flags].into_iter().filter(|f| !f.is_empty()));
                let out = t.link(&[obj], &all, linker);
                assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]), "{mode} {linker:?} {all:?}");
            }
        }
    }
}

#[test]
fn shared_rejects_non_pic_and_preserves_output() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("nonpic", "int value=42; int result(void){return value;}", &[]);
    let out = t.path("shared.wasm");
    std::fs::write(&out, b"previous").unwrap();
    let result =
        t.run(BALD, &argv(&[&"--shared", &"--export=__wasm_call_ctors", &"--export=result", &obj, &"-o", &out]));
    assert!(!result.ok());
    assert!(result.stderr.contains("-fPIC"), "{}", result.stderr);
    assert_eq!(std::fs::read(&out).unwrap(), b"previous");
}

/// wasm-ld applies memory limits and the initial heap to the memory a
/// shared library imports and accepts the stack and table options the
/// loader makes moot, but neither PIC mode can export the table.
#[test]
fn shared_memory_layout_options_match_wasm_ld() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("shared_layout", "int value = 42; int get(void) { return value; }", &["-fPIC"]);
    for flags in [
        &[][..],
        &["--max-memory=131072"],
        &["--initial-memory=131072"],
        &["--initial-memory=131072", "--max-memory=196608"],
        &["-z", "stack-size=131072"],
        &["--stack-first"],
        &["--initial-heap=131072"],
        &["--initial-heap=131072", "--max-memory=196608"],
        &["--growable-table"],
    ] {
        let all = [&["--shared", "--export=get"][..], flags].concat();
        let limits = LINKERS.map(|linker| memory_limits(&t.link(&[&obj], &all, linker), true));
        assert_eq!(limits[0], limits[1], "{flags:?}");
        if flags.first() == Some(&"--initial-heap=131072") {
            // The heap follows the data's page.
            assert_eq!(limits[0].1, 3, "{flags:?}");
        }
    }
    for mode in ["--shared", "--pie"] {
        for linker in LINKERS {
            let p =
                t.run(linker, &argv(&[&mode, &"--no-entry", &"--export-table", &obj, &"-o", &t.path("table.wasm")]));
            assert!(
                p.stderr.contains("-shared/-pie is incompatible with --export-table"),
                "{mode} {linker:?}: {}",
                p.stderr
            );
        }
    }
}

/// Without `--max-memory`, wasm-ld fixes a non-PIC module's shared memory
/// at its initial size and lets PIC output grow to the limit.
#[test]
fn shared_memory_default_maximum_matches_wasm_ld() {
    let Some(t) = W::new() else { return };
    let source = "int value = 42; int get(void) { return value; }";
    let obj = t.obj("shared_max", source, &["-matomics", "-mbulk-memory"]);
    let pic = t.obj("shared_max_pic", source, &["-matomics", "-mbulk-memory", "-fPIC"]);
    for (input, flags, imported) in [
        (&obj, &[][..], false),
        (&obj, &["--import-memory"], true),
        (&obj, &["--initial-memory=262144"], false),
        (&obj, &["--import-memory", "--initial-memory=262144"], true),
        (&pic, &["--pie", "--no-entry"], false),
        (&pic, &["--experimental-pic", "-pie", "--import-memory"], true),
        (&pic, &["--shared"], true),
    ] {
        let all = [&["--shared-memory", "--export=get"][..], flags].concat();
        let limits = LINKERS.map(|linker| memory_limits(&t.link(&[input], &all, linker), imported));
        assert_eq!(limits[0], limits[1], "{flags:?}");
        if input == &obj {
            assert_eq!(Some(limits[0].1), limits[0].2, "{flags:?}");
        }
    }
}
