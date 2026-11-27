#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::PathBuf;

use crate::harness::{W, diagnostics, execute_with, run_command, trapped};
use crate::support::names;
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::{Linker, node_runs_wasm64};
use serde_json::{Value, json};

#[test]
fn unresolved_symbol_policies() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "missing",
        "extern int absent; extern int missing(void); int *pointer=&absent+3; \
         int address(void) { return (unsigned long)pointer; } int call(void) { return missing(); }",
        &[],
    );
    let inputs = [a];
    let flags = ["--export=address", "--export=call"];
    let with = |extra: &'static str| [&flags[..], &[extra]].concat();
    let expression = format!("[e.address(),{}]", trapped("e.call()"));
    t.compare_with(&inputs, &with("--unresolved-symbols=ignore-all"), &expression, json!([0, true]), "{}");
    let host = "{env:{missing:()=>42}}";
    t.compare_with(&inputs, &with("--allow-undefined"), "[e.address(),e.call()]", json!([0, 42]), host);
    let failed = t.try_link(Linker::Bald, &inputs, &with("--import-undefined"), &t.path("bad.wasm"));
    assert!(!failed.ok());
    assert!(failed.stderr.contains("undefined symbol: absent"));
    let allowed = t.path("allowed.txt");
    std::fs::write(&allowed, "missing\nabsent\n").unwrap();
    let file = format!("--allow-undefined-file={}", allowed.display());
    t.compare_with(&inputs, &[&flags[..], &[&file]].concat(), "[e.address(),e.call()]", json!([0, 42]), host);
}

/// As in wasm-ld, an ignored strong reference's address is a table slot
/// holding a trap stub, one per symbol, shared by every object that refers to
/// it, even weakly; a weak-only one stays null.
#[test]
fn ignored_undefined_function_addresses() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "ignored_a",
        "__attribute__((weak)) int x(void); __attribute__((weak)) int wk(void); long pa(void) { return (long)&x; } \
         long pk(void) { return (long)&wk; } int ca(void) { return wk(); }",
        &[],
    );
    let b = t.obj(
        "ignored_b",
        "int x(void); int z(void); int w(int,int); int (*tablep)(void) = &x; long pb(void) { return (long)&x; } \
         long pd(void) { return (long)tablep; } long pz(void) { return (long)&z; } long pw(void) { return (long)&w; } \
         int cb(void) { return x() + z() + w(1,2); }",
        &[],
    );
    let exports: Vec<_> =
        ["pa", "pk", "pb", "pd", "pz", "pw", "ca", "cb"].iter().map(|n| format!("--export={n}")).collect();
    let expression = "[e.pa(),e.pk(),e.pb(),e.pd(),e.pz(),e.pw(),...['ca','cb'].map(f=>{try{e[f]();return false}\
                      catch(x){return x instanceof WebAssembly.RuntimeError}})]";
    for policy in ["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"] {
        for inputs in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            let mut flags: Vec<&str> = exports.iter().map(String::as_str).collect();
            flags.push(policy);
            let results: Vec<Value> = LINKERS
                .iter()
                .map(|&linker| execute_with(&t.link(&inputs, &flags, linker), expression, "{}"))
                .collect();
            assert_eq!(results[0], results[1], "{policy} {inputs:?}");
            let bald = results[0].as_array().unwrap();
            assert_eq!(bald[1], 0);
            assert!([0, 2, 3, 4, 5].iter().all(|&i| bald[i].as_i64().unwrap() > 0), "{bald:?}");
            assert_eq!(bald[0], bald[2]);
            assert_eq!(bald[6..], [json!(true), json!(true)]);
        }
    }
    // Two strong references from different objects share one address.
    let c = t.obj("ignored_c", "int x(void); long pc(void) { return (long)&x; }", &[]);
    for policy in ["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"] {
        for linker in LINKERS {
            let out = t.link(&[b.clone(), c.clone()], &["--export=pb", "--export=pc", policy], linker);
            assert_eq!(execute_with(&out, "e.pb()===e.pc()", "{}"), true, "{linker:?} {policy}");
        }
    }
    // wasm-ld names these stubs for what they are, not for the symbol.
    let mut flags: Vec<&str> = exports.iter().map(String::as_str).collect();
    flags.push("--unresolved-symbols=ignore-all");
    let module = std::fs::read(t.link(&[a, b], &flags, Linker::Bald)).unwrap();
    let function_names = names(&module, 1);
    assert!(function_names.iter().any(|n| n == "undefined_stub"), "{function_names:?}");
    assert!(function_names.iter().any(|n| n == "undefined_weak:wk"), "{function_names:?}");
    assert!(!function_names.iter().any(|n| n.ends_with(":x")), "{function_names:?}");
}

/// wasm-ld gives an ignored strong reference a table slot only when the first
/// live relocation it scans against the symbol (each input's code, then its
/// data) takes its address. Any other reference marks it a stub first, and
/// its address is then null everywhere.
#[test]
fn ignored_undefined_function_slot_follows_scan_order() {
    let Some(t) = W::new() else { return };
    let one = t.obj("scan_one", "int f(void); int cg(void){return f();} long pa(void){return (long)&f;}", &[]);
    let call = t.obj("scan_call", "int f(void); int cc(void){return f();}", &[]);
    let weak = t.obj("scan_weak", "__attribute__((weak)) int f(void); int cw(void){return f?f():-1;}", &[]);
    let data = t.obj("scan_data", "int f(void); int (*fp)(void)=&f; long pd(void){return (long)fp;}", &[]);
    let mixed = t.obj(
        "scan_mixed",
        "int f(void); int (*fp)(void)=&f; long pd(void){return (long)fp;} int cg(void){return f();}",
        &[],
    );
    let names = ["cg", "pa", "cc", "cw", "pd"];
    let expression = format!(
        "(()=>{{const r={{}};for(const k of {})if(e[k]){{try{{r[k]=e[k]()}}catch(x){{r[k]=x instanceof \
         WebAssembly.RuntimeError?'trap':String(x)}}}}return r}})()",
        json!(names)
    );
    let exports: Vec<_> = names.iter().map(|n| format!("--export-if-defined={n}")).collect();
    let cases: [(Vec<PathBuf>, Value); 7] = [
        (vec![one.clone()], json!({"pa": 0})),
        (vec![call.clone(), weak.clone()], json!({"cw": -1})),
        (vec![weak.clone(), call.clone()], json!({"cw": "trap"})),
        (vec![call.clone(), data.clone()], json!({"pd": 0})),
        (vec![data.clone(), call.clone()], json!({})),
        (vec![mixed], json!({"pd": 0})),
        (vec![weak, one], json!({"pa": 1})),
    ];
    let mut last = Value::Null;
    for policy in ["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"] {
        for (inputs, expected) in &cases {
            let mut flags: Vec<&str> = exports.iter().map(String::as_str).collect();
            flags.push(policy);
            let results: Vec<Value> = LINKERS
                .iter()
                .map(|&linker| execute_with(&t.link(inputs, &flags, linker), &expression, "{}"))
                .collect();
            assert_eq!(results[0], results[1], "{policy} {inputs:?}");
            for (key, value) in expected.as_object().unwrap() {
                assert_eq!(&results[0][key], value, "{policy} {inputs:?} {key}");
            }
            last = results[0].clone();
        }
    }
    assert!(last["pa"].as_i64().unwrap() > 0);
}

/// One strong reference makes a missing function strong, so a weak reference
/// elsewhere shares its import and its address, as in wasm-ld.
#[test]
fn weak_reference_to_imported_function() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "weak_import_a",
        "__attribute__((weak)) int x(void); long pa(void) { return (long)&x; } int ca(void) { return &x ? x() : 0; }",
        &[],
    );
    let b = t.obj(
        "weak_import_b",
        "int x(void); int (*tablep)(void) = &x; long pb(void) { return (long)&x; } long pd(void) { return (long)tablep; }",
        &[],
    );
    let policies: [&[&str]; 3] =
        [&["--allow-undefined"], &["--import-undefined"], &["--unresolved-symbols=ignore-all", "--allow-undefined"]];
    for policy in policies {
        for inputs in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            let flags = [&["--export=pa", "--export=pb", "--export=pd", "--export=ca"], policy].concat();
            t.compare_with(&inputs, &flags, "[e.pa(),e.pb(),e.pd(),e.ca()]", json!([1, 1, 1, 42]), "{env:{x:()=>42}}");
        }
    }
}

/// wasm-ld makes a missing symbol strong when any input refers to it
/// strongly, even from code that garbage collection then drops.
#[test]
fn dead_strong_reference_makes_symbol_strong() {
    let Some(t) = W::new() else { return };
    let weak = t.obj(
        "dead_strong_weak",
        "__attribute__((weak)) int f(void); long pa(void){return (long)&f;} int ca(void){return &f ? f() : -1;}",
        &[],
    );
    let dead = t.obj("dead_strong_dead", "int f(void); int deadfn(void){return f();} int live(void){return 5;}", &[]);
    let expression =
        "[e.pa(),(()=>{try{return e.ca()}catch(x){return x instanceof WebAssembly.RuntimeError?'trap':String(x)}})()]";
    for policy in ["--allow-undefined", "--import-undefined", "--unresolved-symbols=ignore-all"] {
        for inputs in [[weak.clone(), dead.clone()], [dead.clone(), weak.clone()]] {
            let flags = ["--export=pa", "--export=ca", "--export=live", policy];
            let results: Vec<Value> = LINKERS
                .iter()
                .map(|&linker| execute_with(&t.link(&inputs, &flags, linker), expression, "{env:{f:()=>7}}"))
                .collect();
            assert_eq!(results[0], results[1], "{policy} {inputs:?}");
            assert!(results[0][0].as_i64().unwrap() > 0, "{policy} {inputs:?}");
        }
    }
    // Weak undefined data turns strong too, so it is reported.
    let weak_data =
        t.obj("dead_strong_weak_data", "extern int d __attribute__((weak)); long pd(void){return (long)&d;}", &[]);
    let dead_data =
        t.obj("dead_strong_dead_data", "extern int d; int deadd(void){return d;} int live(void){return 5;}", &[]);
    for linker in LINKERS {
        let result = t.try_link(
            linker,
            &[weak_data.clone(), dead_data.clone()],
            &["--export=pd", "--export=live"],
            &t.path("dead_strong.wasm"),
        );
        assert!(!result.ok(), "{linker:?}");
        assert!(result.stderr.contains("undefined symbol: d"), "{linker:?}");
    }
}

/// Like wasm-ld, `--import-undefined` turns only undefined functions into
/// imports; globals, tables and tags still follow the unresolved policy.
#[test]
fn import_undefined_covers_only_functions() {
    let Some(t) = W::new() else { return };
    let body = ".functype run () -> (i32)\n.section .text.run,\"\",@\n.globl run\n.type run,@function\nrun:\n\
                .functype run () -> (i32)\n";
    let cases: [(&str, &str, &str, &str, &[&str]); 3] = [
        ("global", "g1", ".globaltype g1, i32, immutable\n", "global.get g1\n", &[]),
        ("table", "tab", ".tabletype tab, externref\n", "table.size tab\n", &["-mreference-types"]),
        ("tag", "ex", ".tagtype ex i32\n", "i32.const 1\nthrow ex\n", &["-mexception-handling"]),
    ];
    for (kind, symbol, declaration, code, features) in cases {
        let obj =
            t.assembled(&format!("undefined_{kind}"), &format!("{declaration}{body}{code}end_function\n"), features);
        for linker in LINKERS {
            let variants: [(&[&str], bool, bool); 3] = [
                (&["--import-undefined"], false, false),
                (&["--import-undefined", "--warn-unresolved-symbols"], true, true),
                (&["--allow-undefined"], true, false),
            ];
            for (flags, success, warning) in variants {
                let all = [&["--export=run"], flags].concat();
                let result = t.try_link(linker, std::slice::from_ref(&obj), &all, &t.path("undefined.wasm"));
                let text = &result.stderr;
                let context = format!("{kind} {linker:?} {flags:?}: {text}");
                assert_eq!(result.ok(), success, "{context}");
                if warning || !success {
                    assert!(text.contains(&format!("undefined symbol: {symbol}")), "{context}");
                }
                assert_eq!(text.contains("warning:"), warning, "{context}");
            }
        }
    }
}

#[test]
fn unresolved_warnings_and_fatal_output_preservation() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "warning",
        "extern int missing(void); extern int absent; int call(void){return missing();} \
         unsigned long address(void){return (unsigned long)&absent;}",
        &[],
    );
    let inputs = [obj];
    let out = t.path("warnings.wasm");
    let flags = ["--export=call", "--export=address", "--warn-unresolved-symbols"];
    let with = |extra: &[&'static str]| [&flags[..], extra].concat();
    for linker in LINKERS {
        let result = t.try_link(linker, &inputs, &flags, &out);
        assert!(result.ok(), "{linker:?}");
        let text = result.stderr;
        for needle in ["warning:", "undefined symbol: missing", "undefined symbol: absent"] {
            assert!(text.contains(needle), "{linker:?}: {text}");
        }
        assert_eq!(execute_with(&out, &format!("[e.address(),{}]", trapped("e.call()")), "{}"), json!([0, true]));
        std::fs::write(&out, b"previous output").unwrap();
        let failed = t.try_link(linker, &inputs, &with(&["--fatal-warnings"]), &out);
        assert!(!failed.ok(), "{linker:?}");
        assert_eq!(std::fs::read(&out).unwrap(), b"previous output");
        let result = t.try_link(linker, &inputs, &with(&["--fatal-warnings", "--no-fatal-warnings"]), &out);
        assert!(result.ok(), "{linker:?}");
    }
    let result = t.try_link(Linker::Bald, &inputs, &with(&["--fatal-warnings", "--no-warnings"]), &out);
    assert!(result.ok());
    assert!(!result.stderr.contains("warning:"));
}

#[test]
fn warning_policy_precedence() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("policy_warning", "extern int missing(void); int call(void){return missing();}", &[]);
    let cases: [(&[&str], bool, bool); 9] = [
        (&["--warn-unresolved-symbols"], true, true),
        (&["--warn-unresolved-symbols", "--error-unresolved-symbols"], false, false),
        (&["--error-unresolved-symbols", "--warn-unresolved-symbols"], true, true),
        (&["--warn-unresolved-symbols", "--unresolved-symbols=ignore-all"], true, false),
        (&["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"], true, false),
        (&["--warn-unresolved-symbols", "--unresolved-symbols=report-all"], true, true),
        (&["--warn-unresolved-symbols", "--allow-undefined"], true, false),
        (&["--warn-unresolved-symbols", "--import-undefined"], true, false),
        (&["--warn-unresolved-symbols", "--unresolved-symbols=import-dynamic", "--experimental-pic"], true, false),
    ];
    for linker in LINKERS {
        for (flags, success, warning) in cases {
            let all = [&["--export=call"], flags].concat();
            let result = t.try_link(linker, std::slice::from_ref(&obj), &all, &t.path("policy.wasm"));
            let context = format!("{linker:?} {flags:?}: {}", result.stderr);
            assert_eq!(result.ok(), success, "{context}");
            assert_eq!(result.stderr.contains("warning:"), warning, "{context}");
        }
    }
}

#[test]
fn allow_undefined_overrides_warning_policy() {
    let Some(t) = W::new() else { return };
    let obj =
        t.obj("allow_warning", "extern int absent; unsigned long address(void){return (unsigned long)&absent;}", &[]);
    for linker in LINKERS {
        for order in [
            ["--allow-undefined", "--unresolved-symbols=report-all"],
            ["--unresolved-symbols=report-all", "--allow-undefined"],
        ] {
            let out = t.path("allow.wasm");
            let flags = [&["--export=address", "--warn-unresolved-symbols", "--fatal-warnings"][..], &order].concat();
            let result = t.try_link(linker, std::slice::from_ref(&obj), &flags, &out);
            assert!(result.ok(), "{linker:?} {order:?}");
            assert!(!result.stderr.contains("warning:"), "{linker:?} {order:?}");
            assert_eq!(execute_with(&out, "e.address()", "{}"), 0);
        }
    }
}

#[test]
fn warning_liveness_and_allow_lists() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "warning_live",
        "extern int dead(void); int unused(void){return dead();}
         __attribute__((weak)) extern int weak(void);
         extern int host(void); int result(void){return host()+(weak?weak():0);}",
        &[],
    );
    let allowed = t.path("allowed.txt");
    std::fs::write(&allowed, "host\n").unwrap();
    let file = format!("--allow-undefined-file={}", allowed.display());
    for linker in LINKERS {
        let out = t.path("allowed.wasm");
        let flags = ["--export=result", "--warn-unresolved-symbols", "--fatal-warnings", &file];
        let result = t.try_link(linker, std::slice::from_ref(&obj), &flags, &out);
        assert!(result.ok(), "{linker:?}: {}", result.stderr);
        assert!(!result.stderr.contains("warning:"), "{linker:?}");
        assert_eq!(execute_with(&out, "e.result()", "{env:{host:()=>42}}"), 42);
    }
}

#[test]
fn warning_lto_partial_and_memory64() {
    let Some(t) = W::new() else { return };
    for flags in [&[][..], &["-flto"], &["-flto=thin"], &["--target=wasm64-unknown-unknown"]] {
        let wide = flags.first().is_some_and(|flag| flag.starts_with("--target"));
        if wide && !node_runs_wasm64() {
            continue;
        }
        let obj = t.obj("warning_modes", "extern int missing(void); int call(void){return missing();}", flags);
        let width: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for inputs in [vec![obj.clone()], vec![t.partial(std::slice::from_ref(&obj), width, Linker::Bald)]] {
            let out = t.path("mode.wasm");
            let all = [width, &["--export=call", "--warn-unresolved-symbols"]].concat();
            let result = t.try_link(Linker::Bald, &inputs, &all, &out);
            assert!(result.ok(), "{flags:?}");
            assert_eq!(result.stderr.matches("undefined symbol: missing").count(), 1, "{flags:?} {inputs:?}");
            assert_eq!(execute_with(&out, &trapped("e.call()"), "{}"), true, "{flags:?}");
        }
    }
}

/// wasm-ld leaves out a missing `--export` under `--allow-undefined`,
/// ignore-all or import-dynamic, warns under `--warn-unresolved-symbols` and
/// fails otherwise. A missing entry is an error under every policy.
#[test]
fn missing_export_follows_the_unresolved_symbol_policy() {
    let Some(t) = W::new() else { return };
    let a = t.obj("missing_export", "int f(int x) { return x + 1; }", &[]);
    let cases: [(&[&str], bool); 7] = [
        (&["--allow-undefined"], true),
        (&["--allow-undefined", "--unresolved-symbols=report-all"], true),
        (&["--unresolved-symbols=ignore-all"], true),
        (&["--unresolved-symbols=import-dynamic"], true),
        (&["--warn-unresolved-symbols"], true),
        (&["--import-undefined"], false),
        (&[], false),
    ];
    let out = t.path("missing.wasm");
    for (flags, linked) in cases {
        for linker in LINKERS {
            let all = [&["--export=f", "--export=absent"], flags].concat();
            let p = t.try_link(linker, std::slice::from_ref(&a), &all, &out);
            let context = format!("{flags:?} {linker:?}: {}", p.stderr);
            assert_eq!(p.ok(), linked, "{context}");
            if linked {
                assert_eq!(execute_with(&out, "['f' in e, 'absent' in e]", "{}"), json!([true, false]), "{context}");
                assert_eq!(flags.contains(&"--warn-unresolved-symbols"), p.stderr.contains("absent"), "{context}");
            } else {
                assert!(p.stderr.contains("symbol exported via --export not found: absent"), "{context}");
            }
            let mut args: Vec<&OsStr> = vec![OsStr::new("--entry=absent")];
            args.extend(flags.iter().map(OsStr::new));
            args.extend([a.as_os_str(), OsStr::new("-o"), out.as_os_str()]);
            let p = run_command(linker.command().args(args));
            assert!(!p.ok(), "{flags:?} {linker:?}");
            assert!(
                p.stderr.contains("entry symbol not defined (pass --no-entry to suppress): absent"),
                "{flags:?} {linker:?}: {}",
                p.stderr
            );
        }
    }
}

/// As in current wasm-ld, a function that code calls with two signatures and
/// nothing defines is an error, weak or not, stubbed or imported, and whether
/// or not the calls are live: it keeps a variant for each signature an object
/// calls it with. References that only take its address are not checked, and
/// a definition turns the mismatch into a warning, once per signature, and a
/// trapping call. The messages are wasm-ld's.
#[test]
fn undefined_calls_with_conflicting_signatures() {
    let Some(t) = W::new() else { return };
    let weak_int = t.obj(
        "conflict_weak_int",
        "__attribute__((weak)) extern int f(int); int a(void) { return f ? f(1) : 7; }",
        &[],
    );
    let weak_void = t.obj(
        "conflict_weak_void",
        "__attribute__((weak)) extern void f(void); int b(void) { if (f) f(); return 8; }",
        &[],
    );
    let strong_void = t.obj("conflict_void", "extern void f(void); int b(void) { f(); return 8; }", &[]);
    let strong_int = t.obj("conflict_int", "extern int f(int); int a(void) { return f(1); }", &[]);
    let address_int = t.obj(
        "conflict_address_int",
        "__attribute__((weak)) extern int f(int); void *a(void) { return (void *)f; }",
        &[],
    );
    let address_void = t.obj(
        "conflict_address_void",
        "__attribute__((weak)) extern void f(void); void *b(void) { return (void *)f; }",
        &[],
    );
    let definition = t.obj("conflict_definition", "int f(int x) { return x + 40; }", &[]);
    let dead_wide = t.obj(
        "conflict_dead_wide",
        "__attribute__((weak)) extern long long f(long long, double); long long dead(void) { return f(1, 2); }",
        &[],
    );
    let dead_wide2 = t.obj(
        "conflict_dead_wide2",
        "extern long long f(long long, double); long long dead2(void) { return f(3, 4); }",
        &[],
    );
    let dead_float = t.obj("conflict_dead_float", "extern float f(float); float dead3(void) { return f(1); }", &[]);
    let weak_def_int = t.obj(
        "conflict_weak_def_int",
        "__attribute__((weak)) int f(int x) { return x + 1; } int a(void) { return f(1); }",
        &[],
    );
    let weak_def_void =
        t.obj("conflict_weak_def_void", "__attribute__((weak)) void f(void) {} int b(void) { f(); return 2; }", &[]);
    let both: &[&str] = &["--export=a", "--export=b"];
    let with = |extra: &'static str| [both, &[extra]].concat();
    let cases: Vec<(Vec<PathBuf>, Vec<&str>, bool)> = vec![
        (vec![weak_int.clone(), weak_void.clone()], both.to_vec(), false),
        (vec![weak_int.clone(), strong_void.clone()], with("--allow-undefined"), false),
        (vec![strong_int.clone(), strong_void.clone()], with("--unresolved-symbols=ignore-all"), false),
        (vec![address_int.clone(), address_void.clone()], both.to_vec(), true),
        (vec![weak_int.clone(), weak_void.clone(), definition.clone()], both.to_vec(), true),
        // Dead callers count.
        (vec![strong_int.clone(), strong_void], vec!["--export=a", "--allow-undefined"], false),
        (vec![dead_wide.clone(), weak_int], vec!["--export=a"], false),
        (
            vec![address_void.clone(), dead_float.clone(), strong_int.clone()],
            vec!["--export=b", "--allow-undefined"],
            false,
        ),
        (
            vec![dead_wide.clone(), dead_wide2.clone(), dead_float, strong_int],
            vec!["--export=a", "--allow-undefined"],
            false,
        ),
        (vec![dead_wide, dead_wide2, weak_void, definition], vec!["--export=b"], true),
        (vec![weak_def_int, weak_def_void], vec!["--export=a"], true),
    ];
    for (inputs, flags, linked) in cases {
        let stderrs: Vec<_> = LINKERS
            .iter()
            .map(|&linker| {
                let p = t.try_link(linker, &inputs, &flags, &t.path("conflict.wasm"));
                assert_eq!(p.ok(), linked, "{inputs:?} {flags:?} {linker:?}: {}", p.stderr);
                diagnostics(&p)
            })
            .collect();
        assert_eq!(stderrs[0], stderrs[1], "{inputs:?} {flags:?}");
        if inputs != [address_int.clone(), address_void.clone()] {
            assert!(stderrs[1][0].contains("function signature mismatch: f"), "{inputs:?} {flags:?}");
        }
    }
}
