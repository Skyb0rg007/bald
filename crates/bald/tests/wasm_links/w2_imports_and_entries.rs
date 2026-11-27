#![cfg(target_os = "linux")]

use crate::w2_support::{BALD, LLD, W, execute, execute_with, function_imports, function_names, read, shared_execute};
use serde_json::json;

#[test]
fn dead_undefined_reference_is_discarded() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj(
        "a",
        "extern int missing(void); int dead(void) { return missing(); } int result(void) { return 42; }",
        &[],
    );
    w.compare(&[&a], &["--export=result"], "e.result()", json!(42));
    let kept = w.fail(BALD, &["--no-entry", "--no-gc-sections", "--export=result", &a, "-o", &w.path("fail.wasm")]);
    assert!(kept.stderr.contains("undefined symbol: missing"), "{}", kept.stderr);
}

#[test]
fn explicit_import_module_and_wasi_call() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj(
        "a",
        "__attribute__((import_module(\"wasi_snapshot_preview1\"), import_name(\"proc_exit\"))) extern void leave(int); \
         void result(void) { leave(42); }",
        &[],
    );
    w.compare_with(
        &[&a],
        &["--export=result"],
        "(() => { try { e.result(); } catch (x) { return x.code; } })()",
        "{wasi_snapshot_preview1: {proc_exit: code => {throw {code};}}}",
        json!(42),
    );
}

/// Only an explicit import name exempts an undefined function; an import
/// module alone just names where an allowed import comes from.
#[test]
fn import_module_alone_needs_an_undefined_policy() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj(
        "import_module_only",
        "__attribute__((import_module(\"host\"))) int hostfn(int); int result(void) { return hostfn(21); }",
        &[],
    );
    for linker in [BALD, LLD] {
        let failed = w.fail(linker, &["--no-entry", "--export=result", &a, "-o", &w.path("import-module.wasm")]);
        assert!(failed.stderr.contains("undefined symbol: hostfn"), "{linker:?}: {}", failed.stderr);
        let out = w.link(&[&a], &["--export=result", "--allow-undefined"], linker);
        assert_eq!(function_imports(&out), ["host.hostfn"], "{linker:?}");
        assert_eq!(execute_with(&out, "e.result()", "{host: {hostfn: x => x*2}}"), json!(42));
        let out = w.link(&[&a], &["--export=result", "--unresolved-symbols=ignore-all"], linker);
        assert_eq!(function_imports(&out), Vec::<String>::new(), "{linker:?}");
    }
}

/// Like wasm-ld, every reference to a function shares its one import, so
/// conflicting import modules or names are errors rather than separate
/// imports.
#[test]
fn import_attributes_are_per_symbol() {
    let Some(w) = W::new(&[]) else { return };
    let importer = |name: &str, attributes: &str, export: &str, symbol: &str| {
        w.obj(
            name,
            &format!(
                "{attributes} int {symbol}(int); \
                 __attribute__((export_name(\"{export}\"))) int {export}(void) {{ return {symbol}(1); }}"
            ),
            &[],
        )
    };
    let m1x = importer("m1x", "__attribute__((import_module(\"m1\"), import_name(\"x\")))", "a", "foo");
    let m2x = importer("m2x", "__attribute__((import_module(\"m2\"), import_name(\"x\")))", "b", "foo");
    let m1y = importer("m1y", "__attribute__((import_module(\"m1\"), import_name(\"y\")))", "b", "foo");
    let plain = importer("plain", "", "b", "foo");
    for (inputs, message) in [
        ([&m1x, &m2x], "import module mismatch for symbol: foo"),
        ([&m2x, &m1x], "import module mismatch for symbol: foo"),
        ([&m1x, &m1y], "import name mismatch for symbol: foo"),
        ([&m1x, &plain], "import module mismatch for symbol: foo"),
    ] {
        for linker in [BALD, LLD] {
            let failed = w.fail(
                linker,
                &["--no-entry", "--allow-undefined", inputs[0], inputs[1], "-o", &w.path("mismatch.wasm")],
            );
            assert!(failed.stderr.contains(message), "{linker:?} {inputs:?}: {}", failed.stderr);
        }
    }
    // A reference without an explicit name takes the one given elsewhere.
    // Symbols share an import only when its module, name and type agree.
    let module_only = importer("m1only", "__attribute__((import_module(\"m1\")))", "b", "foo");
    let same = importer("same", "__attribute__((import_module(\"m1\"), import_name(\"x\")))", "c", "bar");
    let wide = w.obj(
        "wide",
        "__attribute__((import_module(\"m1\"), import_name(\"x\"))) long long baz(long long); \
         __attribute__((export_name(\"d\"))) int d(void) { return baz(1); }",
        &[],
    );
    for inputs in [[&module_only, &m1x, &same, &wide], [&m1x, &module_only, &same, &wide]] {
        for linker in [BALD, LLD] {
            let out = w.link(&inputs.map(String::as_str), &["--allow-undefined"], linker);
            assert_eq!(function_imports(&out), ["m1.x", "m1.x"], "{linker:?} {inputs:?}");
            let names = function_names(&out);
            let mut first_two = [names[&0].clone(), names[&1].clone()];
            first_two.sort();
            assert_eq!(first_two, ["baz", "foo"], "{linker:?} {inputs:?}");
        }
    }
}

/// Pinned wasm-ld 23 retains the PIC function import but binds ignored
/// calls to a trap. An explicit import policy calls the loader's function.
#[test]
fn pic_ignore_all_traps_without_an_import_policy() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("pic_ignore_all", "extern int callback(int); int result(void) { return callback(21); }", &["-fPIC"]);
    let address = w.obj(
        "pic_ignore_all_address",
        "extern int callback(int); long result(void) { return (long)callback; }",
        &["-fPIC"],
    );
    let policies = [
        (&["--unresolved-symbols=ignore-all"][..], false),
        (&["--unresolved-symbols=ignore-all", "--import-undefined"], true),
        (&["--unresolved-symbols=import-dynamic"], true),
    ];
    let expression = "[a,b].map(e => { try { return e.result(); } \
        catch (error) { return error instanceof WebAssembly.RuntimeError ? 'trap' : error.message; } })";
    for mode in ["--shared", "--pie"] {
        for linker in [BALD, LLD] {
            for (policy, calls_host) in policies {
                let out = w.link(&[&a], &[&[mode, "--export=result"][..], policy].concat(), linker);
                assert_eq!(function_imports(&out), ["env.callback"], "{mode} {linker:?} {policy:?}");
                let expected = if calls_host { json!([42, 42]) } else { json!(["trap", "trap"]) };
                assert_eq!(shared_execute(&out, expression), expected, "{mode} {linker:?} {policy:?}");
            }
            // Address-only references use GOT.func rather than retaining an
            // unused function import for the trapping call target.
            let out = w.link(&[&address], &[mode, "--export=result", "--unresolved-symbols=ignore-all"], linker);
            assert_eq!(function_imports(&out), Vec::<String>::new(), "{mode} {linker:?}");
            assert_eq!(shared_execute(&out, "[a.result(),b.result()]"), json!([1, 1]), "{mode} {linker:?}");
        }
    }
}

/// wasm-ld drops what a constructor returns; only arguments are errors.
#[test]
fn constructor_results_are_dropped() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj(
        "ctor_result",
        "volatile int x; __attribute__((constructor)) int init(void) { x+=42; return x; } int result(void) { return x; }",
        &[],
    );
    w.compare(
        &[&a],
        &["--export=result", "--export=__wasm_call_ctors"],
        "(e.__wasm_call_ctors(), e.result())",
        json!(42),
    );
    let b = w.obj("ctor_argument", "__attribute__((constructor)) void init(int y) { (void)y; }", &[]);
    for linker in [BALD, LLD] {
        let failed = w.fail(linker, &["--no-entry", &b, "-o", &w.path("ctor.wasm")]);
        assert!(
            failed.stderr.contains("constructor functions cannot take arguments: init"),
            "{linker:?}: {}",
            failed.stderr
        );
    }
}

/// Build systems probe with -o /dev/null, whose directory is not writable:
/// the temporary output must not be created beside it.
#[test]
fn output_to_dev_null() {
    let Some(w) = W::new(&[]) else { return };
    let small = w.obj("null_small", "int value = 5; int result(void) { return value; }", &[]);
    let large = w.obj("null_large", "char big[64<<20] = {1}; char *result(void) { return big; }", &[]);
    for obj in [&small, &large] {
        for flags in [&["--no-entry", "--export=result"][..], &["-r"]] {
            w.run(BALD, &[flags, &[obj, "-o", "/dev/null"]].concat());
        }
    }
    use std::os::unix::fs::FileTypeExt;
    assert!(std::fs::metadata("/dev/null").unwrap().file_type().is_char_device());
}

#[test]
fn default_entry_is_exported() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("a", "int _start(void) { return 42; }", &[]);
    let out = w.path("entry.wasm");
    w.run(BALD, &[&a, "-o", &out]);
    assert_eq!(execute(&out, "e._start()"), json!(42));
}

/// wasm-ld treats --entry= (empty) as --no-entry.
#[test]
fn empty_entry_means_no_entry() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("no_start", "int value(void) { return 42; }", &[]);
    let out = w.path("empty_entry.wasm");
    for linker in [BALD, LLD] {
        for flag in [&["--entry="][..], &["-e", ""]] {
            w.run(linker, &[flag, &["--export=value", &a, "-o", &out]].concat());
            assert_eq!(execute(&out, "Object.keys(e).sort()"), json!(["memory", "value"]), "{linker:?} {flag:?}");
        }
    }
}

/// wasm-ld stops at a missing entry before it checks the exports.
#[test]
fn missing_entry_is_reported_before_missing_exports() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("entry_missing", "int value(void) { return 42; }", &[]);
    for linker in [BALD, LLD] {
        let failed = w.fail(linker, &["--entry=foo", "--export=bar", &a, "-o", &w.path("missing.wasm")]);
        assert!(
            failed.stderr.contains("entry symbol not defined (pass --no-entry to suppress): foo"),
            "{linker:?}: {}",
            failed.stderr
        );
        assert!(!failed.stderr.contains("bar"), "{linker:?}: {}", failed.stderr);
    }
}

#[test]
fn allow_multiple_definitions_keeps_the_first() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("first", "int value=12; int result(void){return value;}", &[]);
    let b = w.obj("second", "int value=42; int result(void){return value+1;}", &[]);
    let lld_allows = w.run(LLD, &["--help"]).stdout.contains("--allow-multiple-definition");
    for linker in if lld_allows { vec![BALD, LLD] } else { vec![BALD] } {
        for partial in [false, true] {
            for (inputs, expected) in [([&a, &b], 12), ([&b, &a], 43)] {
                let inputs = inputs.map(String::as_str);
                let inputs = if partial {
                    vec![w.partial(&inputs, &["--allow-multiple-definition"], linker)]
                } else {
                    inputs.map(String::from).to_vec()
                };
                let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
                let out = w.link(&inputs, &["--allow-multiple-definition", "--export=result"], linker);
                assert_eq!(execute(&out, "e.result()"), json!(expected), "{linker:?} {partial}");
            }
        }
        w.fail(
            linker,
            &[
                "--no-entry",
                "--allow-multiple-definition",
                "--no-allow-multiple-definition",
                &a,
                &b,
                "-o",
                &w.path("duplicate.wasm"),
            ],
        );
    }
}

#[test]
fn undefined_error_limit_and_warning_color() {
    let Some(w) = W::new(&[]) else { return };
    let obj = w.obj(
        "missing_many",
        "extern int missing_a(void), missing_b(void), missing_c(void); \
         int result(void){return missing_a()+missing_b()+missing_c();}",
        &[],
    );
    let out = w.path("missing.wasm");
    for linker in [BALD, LLD] {
        for (limit, expected) in [(1, 1), (2, 2), (0, 3)] {
            std::fs::write(&out, b"previous").unwrap();
            let failed =
                w.fail(linker, &["--no-entry", "--export=result", &format!("--error-limit={limit}"), &obj, "-o", &out]);
            assert_eq!(failed.stderr.matches("undefined symbol:").count(), expected, "{linker:?} {limit}");
            assert_eq!(read(&out), b"previous");
        }
        for (mode, color) in [("always", true), ("never", false)] {
            let result = w.run(
                linker,
                &[
                    "--no-entry",
                    "--export=result",
                    "--warn-unresolved-symbols",
                    &format!("--color-diagnostics={mode}"),
                    &obj,
                    "-o",
                    &w.path("warnings.wasm"),
                ],
            );
            assert_eq!(result.stderr.contains("\x1b["), color, "{linker:?} {mode}");
        }
    }
}
