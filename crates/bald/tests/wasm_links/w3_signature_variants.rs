//! Duplicate definitions, competing signature variants and signature
//! mismatches of definitions and imports, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::harness::{W, differential_linkers, execute, execute_with, p, wide_flag, widths};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::path::PathBuf;

const BALD: Linker = Linker::Bald;
const LLD: Linker = Linker::Lld;
const STRIP: [&[&str]; 2] = [&[], &["--strip-all", "--compress-relocations"]];
/// Maps calls to whether each traps.
const TRAPS: &str = "map(f=>{try{f();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})";

fn pic(wide: bool) -> Vec<&'static str> {
    let mut flags = vec!["-fPIC", "-fvisibility=default"];
    if wide {
        flags.push("--target=wasm64-unknown-unknown");
    }
    flags
}

fn strs<'a>(paths: &[&'a PathBuf]) -> Vec<&'a str> {
    paths.iter().map(|path| p(path)).collect()
}

#[test]
fn duplicate_and_signature_errors_preserve_output() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "int value(void) { return 42; }", &[]);
    let b = t.obj("b", "int value(void) { return 1; }", &[]);
    let c = t.obj("c", "extern int value(int); int result(void) { return value(1); }", &[]);
    let out = t.path("output.wasm");
    std::fs::write(&out, b"keep me").unwrap();
    for (inputs, expected) in [([&a, &b], "duplicate symbol"), ([&a, &c], "function signature mismatch")] {
        let result = t.run(BALD, &[&["--no-entry", "--fatal-warnings"], &strs(&inputs)[..], &["-o", p(&out)]].concat());
        assert!(!result.ok(), "expected {expected}: {}", result.stderr);
        assert!(result.stderr.contains(expected), "{}", result.stderr);
        assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
    }
}

/// A later signature-variant group has a duplicate of its own. Variant
/// analysis must still run before reporting the earlier ordinary pair.
#[test]
fn variant_diagnostics_precede_ordinary_duplicates() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let target = [&["-O0"], crate::harness::wide_target(wide)].concat();
        let flags = wide_flag(wide);
        let a = t.obj("precedence_a", "int early(void){return 1;} int late(int x){return x;}", &target);
        let b = t.obj("precedence_b", "int early(void){return 2;} int late(void){return 3;}", &target);
        let c = t.obj("precedence_c", "int late(void){return 4;}", &target);
        for partial in [false, true] {
            let out = t.path(if partial { "precedence.o" } else { "precedence.wasm" });
            let mode: &[&str] = if partial { &["-r"] } else { &["--no-entry", "--export=early"] };
            std::fs::write(&out, b"preserved").unwrap();
            let inputs = [p(&a), p(&b), p(&c), "-o", p(&out)];
            let failed = t.run(BALD, &[flags, mode, &inputs].concat());
            assert!(!failed.ok());
            assert!(failed.stderr.contains("duplicate symbol late"), "{}", failed.stderr);
            assert!(!failed.stderr.contains("duplicate symbol early"), "{}", failed.stderr);
            assert_eq!(std::fs::read(&out).unwrap(), b"preserved");
            for (policy, expected) in [("--noinhibit-exec", 2), ("--allow-multiple-definition", 1)] {
                let linked = t.run_ok(BALD, &[flags, mode, &[policy], &inputs].concat());
                if policy == "--noinhibit-exec" {
                    let late = linked.stderr.find("duplicate symbol late").unwrap();
                    assert!(late < linked.stderr.find("duplicate symbol early").unwrap(), "{}", linked.stderr);
                } else {
                    assert!(!linked.stderr.contains("duplicate symbol"), "{}", linked.stderr);
                }
                let runtime =
                    if partial { t.link(&[&out], &[flags, &["--export=early"]].concat(), BALD) } else { out.clone() };
                assert_eq!(execute(&runtime, "e.early()"), expected, "{wide} {partial} {policy}");
            }
        }
    }
}

#[test]
fn competing_signature_definitions_match_wasm_ld() {
    let Some(t) = W::new() else { return };
    for weak in [false, true] {
        let attribute = if weak { "__attribute__((weak)) " } else { "" };
        let a = t.obj(
            "variant_a",
            &format!("{attribute}int value(int x){{return x+1;}} int good(void){{return value(41);}}"),
            &["-O0"],
        );
        let b = t.obj("variant_b", "int value(void){return 9;} int bad(void){return value();}", &["-O0"]);
        let decl = t.obj("variant_decl", "extern int value(void); int caller(void){return value();}", &["-O0"]);
        for objects in [vec![&a, &b], vec![&b, &a], vec![&decl, &a, &b], vec![&decl, &b, &a]] {
            let probe_out = t.path("probe.wasm");
            let probe_args =
                [&["--no-entry", "--export=good", "--export=bad"], &strs(&objects)[..], &["-o", p(&probe_out)]]
                    .concat();
            if !t.run(LLD, &probe_args).ok() {
                let failed = t.run(BALD, &probe_args);
                assert!(!failed.ok());
                assert!(failed.stderr.contains("duplicate symbol"), "{}", failed.stderr);
                continue;
            }
            for partial in [false, true] {
                // Bald's partial object, with both consumers.
                let inputs = if partial {
                    vec![t.partial(&objects, &[], BALD)]
                } else {
                    objects.iter().map(|o| (*o).clone()).collect()
                };
                let inputs: Vec<&PathBuf> = inputs.iter().collect();
                let mut flags = vec!["--export=good", "--export=bad"];
                if objects.contains(&&decl) {
                    flags.push("--export=caller");
                }
                if !partial {
                    flags.push("--export=value");
                }
                let results: Vec<_> = LINKERS
                    .map(|linker| {
                        let out = t.link(&inputs, &flags, linker);
                        execute(
                            &out,
                            "[... [\"good\",\"bad\",\"caller\"].filter(n=>e[n]).map(n=>{try{return e[n]()}catch(x){\
                             return x instanceof WebAssembly.RuntimeError?\"trap\":\"other\"}}),typeof e.value]",
                        )
                    })
                    .into();
                assert_eq!(results[0], results[1], "{weak} {objects:?} {partial}");
            }
        }
    }
}

/// wasm-ld meets an object's weak definition before those of the members
/// its later references extract, and keeps it although the members are
/// listed first; only the other signature becomes a stub.
#[test]
fn weak_signature_variants_keep_the_definition_met_first() {
    let Some(t) = W::new() else { return };
    let bar = t.obj(
        "first_met_bar",
        "__attribute__((weak)) int foo(void){return 2;} int baz(void); int bar(void){return baz();}",
        &["-O0"],
    );
    let baz = t.obj(
        "first_met_baz",
        "__attribute__((weak)) long long foo(long long x){return x+5;} int baz(void){return 0;}",
        &["-O0"],
    );
    let main = t.obj(
        "first_met_main",
        "__attribute__((weak)) int foo(void){return 1;} int bar(void); int use(void){return bar()+foo();}",
        &["-O0"],
    );
    let archive = t.archive("first_met.a", &[&bar, &baz]);
    for inputs in [[&archive, &main], [&main, &archive]] {
        t.compare(&inputs, &["--export=use"], "e.use()", json!(1));
    }
}

#[test]
fn competing_signature_pointers_and_three_variants_match_wasm_ld() {
    let Some(t) = W::new() else { return };
    let specs = [
        ("a", "int value(int x){return x+1;}", "int", "int", "41"),
        ("b", "int value(void){return 9;}", "int", "void", ""),
        ("c", "double value(double x){return x+0.5;}", "double", "double", "1.0"),
    ];
    let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    for bindings in [[false, false, false], [true, false, true], [true, true, true]] {
        let objects: Vec<PathBuf> = bindings
            .iter()
            .zip(specs)
            .map(|(weak, (label, definition, result, params, arg))| {
                let attribute = if *weak { "__attribute__((weak)) " } else { "" };
                let code = format!(
                    "{attribute}{definition}{result} {label}(void){{return value({arg});}} \
                     {result} (*{label}_ptr)({params})=value; int {label}_address(void){{return {label}_ptr!=0;}}"
                );
                t.obj(label, &code, &["-O0"])
            })
            .collect();
        for order in orders {
            let inputs: Vec<&str> = order.iter().map(|&i| p(&objects[i])).collect();
            for flags in STRIP {
                let out = t.path("variants.wasm");
                let results: Vec<_> = LINKERS
                    .map(|linker| {
                        let linked = t
                            .run(linker, &[&["--no-entry", "--export-all"], flags, &inputs, &["-o", p(&out)]].concat());
                        if linked.ok() {
                            execute(
                                &out,
                                "[... [\"a\",\"b\",\"c\"].map(n=>{try{return e[n]()}catch(x){return \"trap\"}}),\
                                 e.a_address(),e.b_address(),e.c_address()]",
                            )
                        } else {
                            assert!(linked.stderr.contains("duplicate symbol"), "{}", linked.stderr);
                            json!("duplicate")
                        }
                    })
                    .into();
                assert_eq!(results[0], results[1], "{bindings:?} {order:?} {flags:?}");
            }
        }
    }
}

#[test]
fn signature_mismatch_stubs_keep_valid_callers() {
    let Some(t) = W::new() else { return };
    let definition = t.obj("signature_def", "int value(int x){return x+1;}", &[]);
    let good = t.obj("signature_good", "extern int value(int); int good(void){return value(41);}", &[]);
    let bad = t.obj(
        "signature_bad",
        "extern int value(void); int bad(void){return value();} int (*p)(void)=value; \
         int indirect(void){return p();} int address(void){return p!=0;}",
        &["-g"],
    );
    let other = t.obj("signature_other", "extern double value(double); double other(void){return value(1.0);}", &[]);
    let expression = format!("[e.good(),e.value(41),e.address(),... [e.bad,e.indirect,e.other].{TRAPS}]");
    let out = t.path("mismatch.wasm");
    let exports =
        ["--export=good", "--export=bad", "--export=indirect", "--export=address", "--export=other", "--export=value"];
    for linker in LINKERS {
        for flags in STRIP {
            let inputs = [p(&definition), p(&good), p(&bad), p(&other), "-o", p(&out)];
            let result = t.run_ok(linker, &[&["--no-entry"], &exports[..], flags, &inputs].concat());
            assert!(result.stderr.contains("function signature mismatch"), "{}", result.stderr);
            assert_eq!(execute(&out, &expression), json!([42, 42, 0, true, true, true]), "{linker:?} {flags:?}");
        }
    }
    let result =
        t.run_ok(BALD, &["--no-entry", "--export=bad", "--no-warnings", p(&definition), p(&bad), "-o", p(&out)]);
    assert!(!result.stderr.contains("warning:"), "{}", result.stderr);
    assert_eq!(execute(&out, &format!("[e.bad].{TRAPS}[0]")), true);
}

#[test]
fn signature_mismatch_stubs_with_lto_and_partial_inputs() {
    let Some(t) = W::new() else { return };
    let bad = t.obj("bad_partial", "extern int value(void); int bad(void){return value();}", &[]);
    let bad_partial = t.partial(&[&bad], &[], BALD);
    for lto in [&[][..], &["-flto"], &["-flto=thin"]] {
        let definition = t.obj("definition_lto", "int value(int x){return x+1;}", lto);
        for caller in [&bad, &bad_partial] {
            let out = t.link(&[&definition, caller], &["--export=value", "--export=bad"], BALD);
            assert_eq!(execute(&out, &format!("[e.value(41),[e.bad].{TRAPS}[0]]")), json!([42, true]), "{lto:?}");
        }
    }
}

#[test]
fn signature_mismatch_partial_links_recover_in_final_links() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let target: &[&str] = if wide { &["--target=wasm64-unknown-unknown"] } else { &[] };
        let link_flags = wide_flag(wide);
        let definition = t.obj("partial_signature_def", "int value(int x){return x+1;}", target);
        let bad = t.obj(
            "partial_signature_bad",
            "extern int value(void);\nint bad(void){return value();} int (*volatile p)(void)=value;\n\
             int indirect(void){return p();} int address(void){return p!=0;}",
            &[&["-g"], target].concat(),
        );
        let partial = t.path("signature-partial.o");
        let inputs = [p(&definition), p(&bad), "-o", p(&partial)];
        for producer in differential_linkers(wide) {
            let result = t.run_ok(producer, &[&["-r"], link_flags, &inputs].concat());
            assert!(result.stderr.contains("function signature mismatch"), "{}", result.stderr);
            for consumer in differential_linkers(wide) {
                for flags in STRIP {
                    let exports =
                        ["--export=value", "--export=bad", "--export=indirect", "--export=address", "--fatal-warnings"];
                    let out = t.link(&[&partial], &[link_flags, flags, &exports].concat(), consumer);
                    assert_eq!(
                        execute(&out, &format!("[e.value(41),e.address(),... [e.bad,e.indirect].{TRAPS}]")),
                        json!([42, 1, true, true]),
                        "{wide} {producer:?} {consumer:?} {flags:?}"
                    );
                }
            }
            std::fs::write(&partial, b"previous").unwrap();
            let result = t.run(producer, &[&["-r", "--fatal-warnings"], link_flags, &inputs].concat());
            assert!(!result.ok());
            assert_eq!(std::fs::read(&partial).unwrap(), b"previous");
            if producer == BALD {
                let result = t.run_ok(producer, &[&["-r", "--no-warnings"], link_flags, &inputs].concat());
                assert!(!result.stderr.contains("warning:"), "{}", result.stderr);
            }
        }
    }
}

#[test]
fn signature_mismatch_stubs_in_shared_modules_of_both_widths() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let definition = t.obj("definition_pic", "int value(int x){return x+1;}", &pic(wide));
        let bad = t.obj(
            "bad_pic",
            "extern int value(void); int bad(void){return value();} int (*p)(void)=value; int indirect(void){return p();}",
            &pic(wide),
        );
        for linker in differential_linkers(wide) {
            let out = t.link(
                &[&definition, &bad],
                &[&["--shared", "--export=__wasm_call_ctors"], wide_flag(wide)].concat(),
                linker,
            );
            assert_eq!(
                t.shared_execute(
                    &out,
                    &format!("[a.value(41),b.value(41),... [a.bad,a.indirect,b.bad,b.indirect].{TRAPS}]"),
                    "{}",
                    wide,
                    0,
                ),
                json!([42, 42, true, true, true, true]),
                "{wide} {linker:?}"
            );
        }
    }
}

const ADDRESS_USER: &str = "extern void value(void);\nvoid (*volatile p)(void)=value;\n\
                            int indirect(void){return ((int (*)(int))p)(41);}\n\
                            void (*address(void))(void){return value;}";

#[test]
fn address_only_signature_mismatch_is_no_mismatch() {
    let Some(t) = W::new() else { return };
    let definition = t.obj("address_def", "int value(int x){return x+1;}", &[]);
    let caller = t.obj("address_user", ADDRESS_USER, &["-g"]);
    let flags = ["--export=indirect", "--export=address"];
    let expression = "[e.indirect(),e.address()>0]";
    for inputs in [[&definition, &caller], [&caller, &definition]] {
        for linker in LINKERS {
            for extra in STRIP {
                let out = t.path("address.wasm");
                let args =
                    [&["--no-entry", "--fatal-warnings"], &flags[..], extra, &strs(&inputs), &["-o", p(&out)]].concat();
                let result = t.run_ok(linker, &args);
                assert!(!result.stderr.contains("signature mismatch"), "{}", result.stderr);
                assert_eq!(execute(&out, expression), json!([42, true]), "{linker:?} {extra:?}");
            }
            let partial = t.path("address-partial.o");
            t.run_ok(linker, &[&["-r", "--fatal-warnings"], &strs(&inputs)[..], &["-o", p(&partial)]].concat());
            for final_linker in LINKERS {
                let out = t.link(&[&partial], &[&flags[..], &["--fatal-warnings"]].concat(), final_linker);
                assert_eq!(execute(&out, expression), json!([42, true]), "{linker:?} {final_linker:?}");
            }
        }
    }
}

#[test]
fn address_only_signature_mismatch_in_shared_modules_of_both_widths() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let definition = t.obj("address_pic_def", "int value(int x){return x+1;}", &pic(wide));
        let caller = t.obj("address_pic_user", ADDRESS_USER, &pic(wide));
        for linker in differential_linkers(wide) {
            let out = t.path("address-shared.wasm");
            let args = [
                &["--no-entry", "--shared", "--export=__wasm_call_ctors"],
                wide_flag(wide),
                &[p(&caller), p(&definition), "-o", p(&out)],
            ]
            .concat();
            let result = t.run_ok(linker, &args);
            assert!(!result.stderr.contains("signature mismatch"), "{}", result.stderr);
            assert_eq!(
                t.shared_execute(&out, "[a.indirect(),b.indirect(),a.address()>0,b.address()>0]", "{}", wide, 0),
                json!([42, 42, true, true]),
                "{wide} {linker:?}"
            );
        }
    }
}

#[test]
fn signature_mismatched_imports_are_rejected() {
    let Some(t) = W::new() else { return };
    let a = t.obj("import_sig_a", "extern int host(void); int a(void){return host();}", &[]);
    let b = t.obj("import_sig_b", "extern int host(int); int b(void){return host(1);}", &[]);
    for linker in LINKERS {
        let out = t.path("imports.wasm");
        std::fs::write(&out, b"previous").unwrap();
        let result = t
            .run(linker, &["--no-entry", "--export=a", "--export=b", "--allow-undefined", p(&a), p(&b), "-o", p(&out)]);
        assert!(!result.ok(), "{linker:?}");
        assert!(result.stderr.contains("signature mismatch"), "{}", result.stderr);
        assert_eq!(std::fs::read(&out).unwrap(), b"previous");
    }
}

#[test]
fn address_only_import_takes_the_direct_call_signature() {
    let Some(t) = W::new() else { return };
    let direct = t.obj("import_direct", "extern int host(int); int direct(void){return host(41);}", &[]);
    let address = t.obj(
        "import_address",
        "extern void host(void);\nvoid (*volatile p)(void)=host;\nint indirect(void){return ((int (*)(int))p)(41);}",
        &[],
    );
    let same =
        t.obj("import_same", "extern int host(int); int (*volatile q)(int)=host; int same(void){return q(41);}", &[]);
    let flags = ["--allow-undefined", "--export=direct", "--export=indirect", "--export=same", "--fatal-warnings"];
    let expression = "[e.direct(),e.indirect(),e.same()]";
    let imports = "{env:{host:x=>x+1}}";
    for inputs in [[&address, &same, &direct], [&direct, &same, &address], [&same, &direct, &address]] {
        for linker in LINKERS {
            let out = t.link(&inputs, &flags, linker);
            assert_eq!(execute_with(&out, expression, imports), json!([42, 42, 42]), "{linker:?}");
            let partial = t.path("import-address-partial.o");
            t.run_ok(linker, &[&["-r", "--fatal-warnings"], &strs(&inputs)[..], &["-o", p(&partial)]].concat());
            for final_linker in LINKERS {
                let out = t.link(&[&partial], &flags, final_linker);
                assert_eq!(execute_with(&out, expression, imports), json!([42, 42, 42]), "{linker:?} {final_linker:?}");
            }
        }
    }
}

#[test]
fn address_only_imports_without_direct_calls_take_the_first_signature() {
    let Some(t) = W::new() else { return };
    let integer = t.obj(
        "address_integer",
        "extern int host(int); int (*volatile p)(int)=host; int integer(void){return p(41);}",
        &[],
    );
    let empty = t.obj(
        "address_empty",
        "extern void host(void); void (*volatile q)(void)=host; int empty(void){q();return 0;}",
        &[],
    );
    let expression = "[e.integer,e.empty].map(f=>{try{return f()}catch(x){if(x instanceof WebAssembly.RuntimeError)\
                      return \"trap\";throw x}})";
    for (inputs, expected) in [([&integer, &empty], json!([42, "trap"])), ([&empty, &integer], json!(["trap", 0]))] {
        for linker in LINKERS {
            let partial = t.path("address-only-import.o");
            t.run_ok(linker, &[&["-r", "--fatal-warnings"], &strs(&inputs)[..], &["-o", p(&partial)]].concat());
            for objects in [inputs.to_vec(), vec![&partial]] {
                let flags = ["--allow-undefined", "--export=integer", "--export=empty", "--fatal-warnings"];
                let out = t.link(&objects, &flags, linker);
                assert_eq!(execute_with(&out, expression, "{env:{host:()=>42}}"), expected, "{linker:?}");
            }
        }
    }
}

#[test]
fn address_only_imports_in_shared_modules_of_both_widths() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let direct =
            t.obj("callback_direct", "extern int callback(int); int direct(void){return callback(21);}", &pic(wide));
        let address = t.obj(
            "callback_address",
            "extern void callback(void);\nvoid (*volatile p)(void)=callback;\n\
             int indirect(void){return ((int (*)(int))p)(21);}",
            &pic(wide),
        );
        for inputs in [[&address, &direct], [&direct, &address]] {
            for linker in differential_linkers(wide) {
                let partial = t.path("callback-partial.o");
                t.run_ok(linker, &[&["-r"], wide_flag(wide), &strs(&inputs), &["-o", p(&partial)]].concat());
                for objects in [inputs.to_vec(), vec![&partial]] {
                    let flags = [
                        &["--shared", "--unresolved-symbols=import-dynamic", "--export=__wasm_call_ctors"],
                        wide_flag(wide),
                    ]
                    .concat();
                    let out = t.link(&objects, &flags, linker);
                    assert_eq!(
                        t.shared_execute(&out, "[a.direct(),a.indirect(),b.direct(),b.indirect()]", "{}", wide, 0),
                        json!([42, 42, 42, 42]),
                        "{wide} {linker:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn address_only_import_keeps_direct_signature_errors() {
    let Some(t) = W::new() else { return };
    let address = t.obj(
        "conflict_address",
        "extern int host(int); int (*volatile p)(int)=host; int address(void){return p(41);}",
        &[],
    );
    let direct = t.obj("conflict_direct", "extern int host(int); int direct(void){return host(41);}", &[]);
    let bad = t.obj("conflict_bad", "extern int host(void); int bad(void){return host();}", &[]);
    for inputs in [[&address, &direct, &bad], [&bad, &address, &direct]] {
        for linker in LINKERS {
            for flags in [
                &["--no-entry", "--allow-undefined", "--export=address", "--export=direct", "--export=bad"][..],
                &["-r"],
            ] {
                let out = t.path("conflict.wasm");
                std::fs::write(&out, b"previous").unwrap();
                let result = t.run(linker, &[flags, &strs(&inputs), &["-o", p(&out)]].concat());
                assert!(!result.ok(), "{linker:?} {flags:?}");
                assert!(result.stderr.contains("mismatch"), "{}", result.stderr);
                assert_eq!(std::fs::read(&out).unwrap(), b"previous");
            }
        }
    }
}

#[test]
fn noinhibit_exec_keeps_the_last_duplicate_unless_multiple_definitions_are_allowed() {
    let Some(t) = W::new() else { return };
    let a = t.obj("duplicate_first", "int value(void){return 21;}", &[]);
    let b = t.obj("duplicate_last", "int value(void){return 42;}", &[]);
    let caller = t.obj("duplicate_caller", "extern int value(void); int result(void){return value();}", &[]);
    let out = t.path("duplicate.wasm");
    for linker in LINKERS {
        for (extra, expected) in [(&[][..], 42), (&["--allow-multiple-definition"], 21), (&["-z", "muldefs"], 21)] {
            let args = [
                &["--no-entry", "--export=result", "--noinhibit-exec"],
                extra,
                &[p(&caller), p(&a), p(&b), "-o", p(&out)],
            ]
            .concat();
            let result = t.run_ok(linker, &args);
            assert_eq!(execute(&out, "e.result()"), expected, "{linker:?} {extra:?}");
            assert_eq!(result.stderr.contains("duplicate symbol"), extra.is_empty(), "{linker:?} {extra:?}");
        }
        let result = t.run(linker, &["--no-entry", "--export=result", "--noinhibit-exec", p(&caller), "-o", p(&out)]);
        assert!(!result.ok());
        assert!(result.stderr.contains("undefined symbol"), "{}", result.stderr);
    }
}
