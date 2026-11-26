//! `--wrap` across native, LTO, archive and partial inputs, and the archive
//! members it extracts, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::w3_support::{Out, TRAP_OR, W, p, sorted_function_names};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::{Value, json};

const BALD: Linker = Linker::Bald;
const LLD: Linker = Linker::Lld;

#[test]
fn wrap_reaches_native_lto_archive_and_partial_callers() {
    let Some(t) = W::new() else { return };
    for mode in [None, Some("-flto=full"), Some("-flto=thin")] {
        let flags: Vec<&str> = mode.into_iter().collect();
        let original = t.obj("wrap_original", "int value(int x){return x+1;}", &flags);
        let caller = t.obj(
            "wrap_caller",
            "extern int value(int); int (*pointer)(int)=value; int result(void){return value(20);} \
             int indirect(void){return pointer(20);}",
            &flags,
        );
        let wrapper = t.obj(
            "wrap_wrapper",
            "extern int __real_value(int); int __wrap_value(int x){return __real_value(x)*2;}",
            &flags,
        );
        let late = t.obj("wrap_later", "extern int value(int); int later(void){return value(1);}", &[]);
        let archive = t.archive("wrap.a", &[&original, &wrapper]);
        for linker in LINKERS {
            for inputs in [vec![&original, &caller, &wrapper], vec![&caller, &archive]] {
                let out = t.link(&inputs, &["--wrap=value", "--export=result", "--export=indirect"], linker);
                assert_eq!(t.execute(&out, "[e.result(),e.indirect()]"), json!([42, 42]), "{mode:?} {linker:?}");
                let partial = t.partial(&inputs, &["--wrap=value"], linker);
                t.compare(
                    &[&partial, &late],
                    &["--export=result", "--export=indirect", "--export=later"],
                    "[e.result(),e.indirect(),e.later()]",
                    json!([42, 42, 2]),
                );
            }
        }
    }
}

/// `-u g` comes after the inputs in wasm-ld, by when the member extracted
/// for `f` defines `g`, so the archive's first provider of `g` is not
/// extracted, nor the member defining the `h` it needs (which duplicates
/// `x`).
#[test]
fn undefined_option_extracts_no_member_for_an_already_defined_symbol() {
    let Some(t) = W::new() else { return };
    let main = t.obj("unreached_main", "int f(void); int result(void){return f();}", &[]);
    let first = t.obj("unreached_first", "int h(void); __attribute__((weak)) int g(void){return 5+h();}", &[]);
    for flags in [&[][..], &["-flto"]] {
        let needed = t.obj("unreached_needed", "int h(void){return 1;} int x(void){return 2;}", flags);
        let later = t.obj(
            "unreached_later",
            "int f(void){return 3;} __attribute__((weak)) int g(void){return 4;} int x(void){return 9;}",
            flags,
        );
        let archive = t.archive("unreached.a", &[&first, &needed, &later]);
        for linker in LINKERS {
            let why = t.path("unreached.tsv");
            let why_flag = format!("--why-extract={}", p(&why));
            let out = t.link(&[&main, &archive], &["--export=result", "--undefined=g", &why_flag], linker);
            assert_eq!(t.execute(&out, "e.result()"), 3, "{flags:?} {linker:?}");
            let rows = std::fs::read_to_string(&why).unwrap();
            assert_eq!(
                rows.lines().skip(1).collect::<Vec<_>>(),
                [format!("{}\t{}(unreached_later.o)\tf", p(&main), p(&archive))],
                "{flags:?} {linker:?}"
            );
        }
    }
}

/// As in wasm-ld, a reference to `__real_value` does not extract the archive
/// member defining `value`, so that member's duplicate of the wrapper's
/// `shared` is no error. wasm-ld then calls an arbitrary function for
/// `__real_value`; bald's call traps.
#[test]
fn real_reference_extracts_no_wrapped_member() {
    let Some(t) = W::new() else { return };
    for flags in [&[][..], &["-flto"]] {
        let wrapper = t.obj(
            "real_lazy_wrapper",
            "int __real_value(void); int shared(void){return 1;} int __wrap_value(void){return __real_value()+shared();}",
            flags,
        );
        let original = t.obj("real_lazy_original", "int value(void){return 2;} int shared(void){return 3;}", flags);
        let archive = t.archive("real_lazy.a", &[&original]);
        for inputs in [[&wrapper, &archive], [&archive, &wrapper]] {
            let why = t.path("real_lazy.tsv");
            let why_flag = format!("--why-extract={}", p(&why));
            let mut rows = Vec::new();
            for linker in LINKERS {
                t.link(&inputs, &["--wrap=value", "--export=__wrap_value", &why_flag], linker);
                rows.push(std::fs::read_to_string(&why).unwrap());
            }
            assert_eq!(rows[0], rows[1], "{flags:?} {inputs:?}");
            let out = t.link(&inputs, &["--wrap=value", "--export=__wrap_value"], BALD);
            assert_eq!(t.execute(&out, &format!("{TRAP_OR}(()=>e.__wrap_value())")), "trap");
        }
    }
}

/// wasm-ld finds the entry before applying `--wrap`: it exports the wrapped
/// definition under the entry's name, keeps the wrapper, and links without
/// one; an `--export` of the name exports the wrapper.
#[test]
fn wrapped_entry_is_the_definition_before_wrapping() {
    let Some(t) = W::new() else { return };
    let target = t.obj("entry_target", "int f(void){return 1;}", &[]);
    let wrapper = t.obj("entry_wrapper", "int __wrap_f(void){return 2;}", &[]);
    let listing = "Object.keys(e).filter(n=>n!==\"memory\").sort().map(n=>[n,e[n]()])";
    let out = t.path("entry.wasm");
    for (inputs, flags, expected) in [
        (vec![&target, &wrapper], &[][..], json!([["f", 1]])),
        (vec![&target], &[], json!([["f", 1]])),
        (vec![&target, &wrapper], &["--export=f"], json!([["__wrap_f", 2], ["f", 1]])),
    ] {
        for linker in LINKERS {
            let inputs: Vec<&str> = inputs.iter().map(|i| p(i)).collect();
            t.run_ok(linker, &[&["--entry=f", "--wrap=f"], flags, &inputs, &["-o", p(&out)]].concat());
            assert_eq!(t.execute(&out, listing), expected, "{flags:?} {linker:?}");
        }
    }
    for linker in LINKERS {
        let result = t.run(linker, &["--entry=f", "--wrap=f", "--export=f", p(&target), "-o", p(&out)]);
        assert!(result.stderr.contains("symbol exported via --export not found: f"), "{linker:?}: {}", result.stderr);
    }
}

/// wasm-ld accepts a wrapped function whose only definition has another
/// signature than the wrapper. Calls whose signature does not match what
/// they reach become trapping stubs, so the module stays valid.
#[test]
fn wrapped_definition_may_differ_from_the_wrapper_signature() {
    let Some(t) = W::new() else { return };
    let main = t.obj("wrap_sig_main", "int value(void); int result(void){return value();}", &[]);
    let wrapper =
        t.obj("wrap_sig_wrapper", "int __real_value(void); int __wrap_value(void){return __real_value()+1000;}", &[]);
    let original = t.obj(
        "wrap_sig_original",
        "long long v(long long a) __asm__(\"value\"); long long v(long long a){return a+90;} \
         long long call_v(void){return v(5);}",
        &[],
    );
    let flags = ["--export=result", "--export=call_v", "--wrap=value"];
    for inputs in [[&main, &wrapper, &original], [&original, &wrapper, &main]] {
        t.link(&inputs, &flags, LLD);
        let out = t.link(&inputs, &flags, BALD);
        assert_eq!(
            t.execute(&out, &format!("[{TRAP_OR}(()=>e.result()),Number(e.call_v())]")),
            json!(["trap", 95]),
            "{inputs:?}"
        );
    }
}

/// Once a bitcode member defines the wrapper, a second member that also
/// defines it is not selected.
#[test]
fn wrapper_defined_in_selected_bitcode_extracts_no_other_member() {
    let Some(t) = W::new() else { return };
    let original = t.obj("wrap_twice_original", "int value(void){return 1;}", &["-flto"]);
    let caller = t.obj("wrap_twice_caller", "int value(void); int result(void){return value();}", &[]);
    let wrappers: Vec<_> = [10, 20]
        .map(|n| {
            t.obj(
                &format!("wrap_twice_{n}"),
                &format!("int __real_value(void); int __wrap_value(void){{return __real_value()+{n};}}"),
                &["-flto"],
            )
        })
        .into();
    let archive = t.archive("wrap_twice.a", &[&original, &wrappers[0], &wrappers[1]]);
    for linker in LINKERS {
        let out = t.link(&[&caller, &archive], &["--wrap=value", "--export=result"], linker);
        assert_eq!(t.execute(&out, "e.result()"), 11, "{linker:?}");
    }
}

/// The body of the function exported as `export`.
fn exported_body(module: &[u8], export: &str) -> Vec<u8> {
    use bald_test_support_wasm_reader::{leb, name, section};
    let exports = section(module, 7, "");
    let mut at = 0;
    let mut index = None;
    for _ in 0..leb(&exports, &mut at) {
        let field = name(&exports, &mut at);
        let kind = exports[at];
        at += 1;
        let found = leb(&exports, &mut at);
        if field == export {
            assert_eq!(kind, 0);
            index = Some(found);
        }
    }
    let code = section(module, 10, "");
    let mut at = 0;
    let mut bodies = Vec::new();
    for _ in 0..leb(&code, &mut at) {
        let size = leb(&code, &mut at) as usize;
        bodies.push(code[at..at + size].to_vec());
        at += size;
    }
    bodies.swap_remove(index.unwrap() as usize)
}

#[test]
fn lto_wrap_preserves_unrelated_optimization() {
    let Some(t) = W::new() else { return };
    for mode in ["-flto=full", "-flto=thin"] {
        let calc = t.obj("calc", "int calc(void){return 42;} int target(void){return 1;}", &[mode]);
        let caller = t.obj(
            "caller",
            "int calc(void),target(void); int answer(void){return calc();} int wrapped(void){return target();}",
            &[mode],
        );
        let wrapper = t.obj("wrapper", "int __wrap_target(void){return 99;}", &[mode]);
        let out = t.link(&[&calc, &caller, &wrapper], &["--wrap=target", "--export=answer", "--export=wrapped"], BALD);
        assert_eq!(t.execute(&out, "[e.answer(),e.wrapped()]"), json!([42, 99]));
        assert_eq!(exported_body(&std::fs::read(&out).unwrap(), "answer"), b"\x00\x41\x2a\x0b", "{mode}");
    }
}

#[test]
fn lto_escaped_symbol_names_wrap() {
    let Some(t) = W::new() else { return };
    for wide in crate::w3_support::widths() {
        for mode in ["-flto=full", "-flto=thin"] {
            let target = if wide { "--target=wasm64" } else { "--target=wasm32" };
            let flags = [target, mode];
            let caller = t.obj(
                "escaped_caller",
                "extern int target(int) __asm__(\"raw.name\"); int result(void){return target(5);}",
                &flags,
            );
            let original = t.obj(
                "escaped_original",
                "int target(int) __asm__(\"raw.name\"); int target(int x){return x+30;}",
                &flags,
            );
            let wrapper = t.obj(
                "escaped_wrapper",
                "extern int real(int) __asm__(\"__real_raw.name\"); int wrapped(int) __asm__(\"__wrap_raw.name\"); \
                 int wrapped(int x){return real(x)+7;}",
                &flags,
            );
            let archive = t.archive("escaped.a", &[&original, &wrapper]);
            for linker in LINKERS {
                for wrapped in [false, true] {
                    let wrap: &[&str] = if wrapped { &["--wrap=raw.name"] } else { &[] };
                    let link_flags = [&["--export=result"], wrap, crate::w3_support::wide_flag(wide)].concat();
                    let out = t.link(&[&caller, &archive], &link_flags, linker);
                    assert_eq!(
                        t.execute(&out, "e.result()"),
                        if wrapped { 42 } else { 35 },
                        "{wide} {mode} {linker:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn wrap_exports_and_missing_wrapper() {
    let Some(t) = W::new() else { return };
    let original = t.obj("wrap_original", "int value(int x){return x+1;}", &[]);
    let wrapper =
        t.obj("wrap_wrapper", "extern int __real_value(int); int __wrap_value(int x){return __real_value(x)*2;}", &[]);
    for linker in LINKERS {
        for (requested, export, expected) in
            [("value", "__wrap_value", 42), ("__real_value", "value", 21), ("__wrap_value", "__wrap_value", 42)]
        {
            let out = t.link(&[&original, &wrapper], &["--wrap=value", &format!("--export={requested}")], linker);
            assert_eq!(t.execute(&out, &format!("e[{export:?}](20)")), expected, "{linker:?} {requested}");
        }
        // The original body keeps its own name; only references move, in a
        // relocatable link too.
        let out = t.link(&[&original, &wrapper], &["--wrap=value", "--export=__wrap_value"], linker);
        assert_eq!(sorted_function_names(&out), ["__wrap_value", "value"], "{linker:?}");
        let partial = t.partial(&[&original, &wrapper], &["--wrap=value"], linker);
        assert_eq!(sorted_function_names(&partial), ["__wrap_value", "value"], "{linker:?}");
        let failed = t.run(
            linker,
            &["--no-entry", "--wrap=value", "--export=value", p(&original), "-o", p(&t.path("missing.wasm"))],
        );
        assert!(!failed.ok());
        // The wrapped name looks up the missing wrapper.
        assert!(failed.stderr.contains("symbol exported via --export not found: value"), "{}", failed.stderr);
        // Nothing calls the missing wrapper: --export-all exports the original
        // body under its name, and other export policies link.
        for flags in [&["--export-all"][..], &["--export-if-defined=value"], &["--export=value", "--allow-undefined"]] {
            let out = t.link(&[&original], &[&["--wrap=value"], flags].concat(), linker);
            let names =
                t.execute(&out, "[WebAssembly.Module.imports(m).length,WebAssembly.Module.exports(m).map(e=>e.name)]");
            let exports: Vec<&str> = names[1].as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect();
            assert_eq!(names[0], 0, "{linker:?} {flags:?}");
            assert_eq!(exports.contains(&"value"), flags == ["--export-all"], "{linker:?} {flags:?}");
            assert!(!exports.contains(&"__wrap_value"), "{linker:?} {flags:?}");
        }
        let out = t.link(&[&original], &["--wrap=absent", "--export=value"], linker);
        assert_eq!(t.execute(&out, "e.value(41)"), 42);
    }
}

/// The distinct `undefined symbol:` lines of `result`, from the object
/// name on.
fn undefined_lines(result: &Out) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in result.stderr.lines().filter(|l| l.contains("undefined symbol:")) {
        let at = line.find("undefined symbol:").unwrap();
        let start = line[..at].strip_suffix(": ").and_then(|head| head.rfind(' ').map(|i| i + 1).or(Some(0)));
        let line = start.map_or(&line[at..], |s| &line[s..]).to_owned();
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines
}

/// wasm-ld names each object that calls a wrapped function whose `__wrap_`
/// symbol nothing defines, not a linker-made stand-in.
#[test]
fn missing_wrapper_blames_its_callers() {
    let Some(t) = W::new() else { return };
    let original = t.obj("blame_original", "void value(void){}", &[]);
    let first = t.obj("blame_first", "void value(void); void first(void){value();}", &[]);
    let pointer = t.obj("blame_pointer", "void value(void); void (*pointer)(void)=value;", &[]);
    let late = t.obj("blame_late", "void value(void); void late(void){value();}", &[]);
    let archive = t.archive("blame.a", &[&late]);
    let out = t.path("blame.wasm");
    let report = |linker: Linker, flags: &[&str]| {
        let args = [
            &["--wrap=value", "--export=first", "--export=pointer"],
            flags,
            &[p(&pointer), p(&first), p(&original), p(&archive), "-u", "late", "--export=late", "-o", p(&out)],
        ]
        .concat();
        let result = t.run(linker, &args);
        (!result.ok(), undefined_lines(&result), result.stderr.contains("warning"))
    };
    for flags in [
        &["--no-entry"][..],
        &["--no-entry", "--unresolved-symbols=report-all"],
        &["--no-entry", "--warn-unresolved-symbols"],
        &["--no-entry", "--unresolved-symbols=ignore-all"],
    ] {
        let expected = report(LLD, flags);
        assert_eq!(report(BALD, flags), expected, "{flags:?}");
        if flags.last() != Some(&"--unresolved-symbols=ignore-all") {
            let blamed = [p(&pointer).to_owned(), p(&first).to_owned(), format!("{}(blame_late.o)", p(&archive))];
            let lines: Vec<String> = blamed.iter().map(|n| format!("{n}: undefined symbol: __wrap_value")).collect();
            assert_eq!(expected.1, lines, "{flags:?}");
        }
    }
}

/// wasm-ld maps every `--wrap` from the unwrapped symbols at once: with
/// `--wrap=foo --wrap=__wrap_foo`, `foo` reaches the `__wrap_foo` body and
/// only references to `__wrap_foo` move on to `__wrap___wrap_foo`.
#[test]
fn wraps_map_the_symbols_before_any_wrapping() {
    let Some(t) = W::new() else { return };
    let original = t.obj("chain_original", "int foo(void){return 7;}", &[]);
    let wrapper = t.obj("chain_wrapper", "int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}", &[]);
    let caller = t.obj("chain_caller", "int foo(void); int call_foo(void){return foo();}", &[]);
    let direct = t.obj("chain_direct", "int __wrap_foo(void); int call_wrap(void){return __wrap_foo();}", &[]);
    for order in [["--wrap=foo", "--wrap=__wrap_foo"], ["--wrap=__wrap_foo", "--wrap=foo"]] {
        t.compare(
            &[&original, &wrapper, &caller],
            &[&order[..], &["--export=call_foo"]].concat(),
            "e.call_foo()",
            json!(17),
        );
        t.compare_with(
            &[&original, &wrapper, &caller, &direct],
            &[&order[..], &["--export=call_foo", "--export=call_wrap", "--allow-undefined"]].concat(),
            "[e.call_foo(),e.call_wrap()]",
            json!([17, 100]),
            "{env:{__wrap___wrap_foo:()=>100}}",
        );
    }
}

/// wasm-ld takes each `--wrap` in turn and wraps a name only if its symbol
/// table holds it then: a name that only a later `--wrap`'s extracted
/// wrapper references stays unwrapped.
#[test]
fn wrap_applies_only_to_names_present_when_reached() {
    let Some(t) = W::new() else { return };
    let used = t.obj("wrap_late_use", "int a(void); int call_a(void){return a();}", &[]);
    let real = t.obj("wrap_late_real", "int a(void){return 9;}", &[]);
    let user = t.obj("wrap_late_user", "int d(void); int __wrap_a(void){return d();}", &[]);
    let wrapper = t.obj("wrap_late_wrapper", "int __wrap_d(void){return 3;}", &[]);
    let archive = t.archive("wrap_late.a", &[&user, &wrapper]);
    for (order, expected) in [(["--wrap=d", "--wrap=a"], 100), (["--wrap=a", "--wrap=d"], 3)] {
        t.compare_with(
            &[&used, &real, &archive],
            &[&order[..], &["--export=call_a", "--allow-undefined"]].concat(),
            "e.call_a()",
            json!(expected),
            "{env:{d:()=>100}}",
        );
    }
    for linker in LINKERS {
        let failed = t.run(
            linker,
            &[
                "--no-entry",
                "--wrap=d",
                "--wrap=a",
                "--export=call_a",
                p(&used),
                p(&real),
                p(&archive),
                "-o",
                p(&t.path("late.wasm")),
            ],
        );
        assert!(!failed.ok(), "{linker:?}");
        assert!(failed.stderr.contains("undefined symbol: d"), "{}", failed.stderr);
    }
}

/// wasm-ld adds each `--wrap`'s symbols in command-line order, so the
/// archive members defining the wrappers, and their data, follow it.
#[test]
fn wrap_extracts_wrappers_in_command_line_order() {
    let Some(t) = W::new() else { return };
    let main = t.obj(
        "wrap_order_main",
        "long a(void), b(void), c(void); long run(int k) { return k == 0 ? a() : k == 1 ? b() : c(); }",
        &[],
    );
    let defs = t.obj(
        "wrap_order_defs",
        "long a(void) { return 1; } long b(void) { return 2; } long c(void) { return 3; }",
        &[],
    );
    let members: Vec<_> = ["a", "b", "c"]
        .iter()
        .enumerate()
        .map(|(i, n)| {
            t.obj(
                &format!("wrap_order_{n}"),
                &format!(
                    "long __real_{n}(void); int {n}data[4] = {{{}}}; \
                     long __wrap_{n}(void) {{ return (long){n}data * 8 + __real_{n}(); }}",
                    i + 1
                ),
                &[],
            )
        })
        .collect();
    let archive = t.archive("wrap_order.a", &[&members[2], &members[0], &members[1]]);
    let expression = "[0,1,2].map(k=>e.run(k))";
    for order in [["b", "a", "c"], ["c", "b", "a"]] {
        for inputs in [[&main, &defs, &archive], [&archive, &main, &defs]] {
            let wraps: Vec<String> = order.iter().map(|n| format!("--wrap={n}")).collect();
            let mut flags = vec!["--export=run"];
            flags.extend(wraps.iter().map(String::as_str));
            let expected: Value = t.execute(&t.link(&inputs, &flags, LLD), expression);
            assert_eq!(t.execute(&t.link(&inputs, &flags, BALD), expression), expected, "{order:?} {inputs:?}");
        }
    }
}
