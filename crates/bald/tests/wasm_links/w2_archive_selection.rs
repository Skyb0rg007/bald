#![cfg(target_os = "linux")]

use crate::w2_support::{BALD, LLD, W, execute, execute_with, function_names, lto_helper, read};
use serde_json::json;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[test]
fn start_lib_lazy_native_and_bitcode() {
    let Some(w) = W::new(&[]) else { return };
    let mut entry = String::new();
    for mode in [&[][..], &["-flto=full"], &["-flto=thin"]] {
        entry = w.obj("entry", "extern int middle(void); int result(void){return middle();}", mode);
        let middle = w.obj("middle", "extern int last(void); int middle(void){return last();}", mode);
        let last = w.obj("last", "int last(void){return 42;}", mode);
        let unused = w.obj("unused", "extern int missing(void); int unused(void){return missing();}", mode);
        // As in wasm-ld, an unterminated --start-lib runs to the end.
        for linker in [BALD, LLD] {
            for (partial, end) in [(false, true), (true, true), (false, false), (true, false)] {
                let mut inputs =
                    vec![entry.clone(), "--start-lib".into(), unused.clone(), middle.clone(), last.clone()];
                if end {
                    inputs.push("--end-lib".into());
                }
                let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
                let combined = w.path("startlib.o");
                let inputs = if partial {
                    w.run(linker, &[&["-r"][..], &inputs, &["-o", &combined]].concat());
                    vec![combined.as_str()]
                } else {
                    inputs
                };
                let out = w.path("startlib.wasm");
                w.run(linker, &[&["--no-entry", "--export=result"][..], &inputs, &["-o", &out]].concat());
                assert_eq!(execute(&out, "e.result()"), json!(42), "{mode:?} {linker:?} {partial} {end}");
            }
        }
    }
    for linker in [BALD, LLD] {
        let stray = w.fail(linker, &[&entry, "--end-lib", "-o", &w.path("stray.wasm")]);
        assert!(stray.stderr.contains("stray --end-lib"), "{linker:?}: {}", stray.stderr);
    }
}

#[test]
fn lazy_archive_transitive_and_unused_member() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("a", "extern int middle(void); int result(void) { return middle(); }", &[]);
    let b = w.obj("b", "extern int last(void); int middle(void) { return last(); }", &[]);
    let c = w.obj("long_archive_member_name", "int last(void) { return 42; }", &[]);
    let d = w.obj("unused", "extern int missing(void); int unused(void) { return missing(); }", &[]);
    let archive = w.archive("libhelpers.a", &[&d, &c, &b]);
    w.compare(&[&a, &archive], &["--export=result"], "e.result()", json!(42));
}

const HOOK_IMPORTS: &str = "(()=>{globalThis.calls=[];return {env:{hook:v=>calls.push(v)}}})()";

/// As in wasm-ld, a member extracted only for dead code contributes no
/// constructors; --whole-archive or a live definition from the member keeps
/// them.
#[test]
fn archive_member_constructors_need_a_live_definition() {
    let Some(w) = W::new(&[]) else { return };
    let lib = w.obj(
        "ctor_lib",
        "int def_fn(void); int lib_func(void) { return 1; } int unused_lib_func(void) { return def_fn(); }",
        &[],
    );
    let ctor = w.obj(
        "ctor_member",
        "extern void hook(int); int def_fn(void) { return 2; } \
         __attribute__((constructor)) static void init(void) { hook(99); }",
        &[],
    );
    let archive = w.archive("libctors.a", &[&lib, &ctor]);
    let only_lib = "int lib_func(void); int result(void) { return lib_func(); }";
    for (source, inputs, expected) in [
        (only_lib, &[archive.as_str()][..], json!([1, []])),
        (only_lib, &["--whole-archive", &archive, "--no-whole-archive"], json!([1, [99]])),
        (
            "int lib_func(void), def_fn(void); int result(void) { return lib_func() + def_fn(); }",
            &[&archive],
            json!([3, [99]]),
        ),
    ] {
        let main = w.obj("ctor_main", source, &[]);
        for linker in [BALD, LLD] {
            let out = w.link(
                &[&[main.as_str()][..], inputs].concat(),
                &["--export=result", "--export=__wasm_call_ctors", "--allow-undefined"],
                linker,
            );
            let calls = execute_with(&out, "(e.__wasm_call_ctors(), [e.result(), calls])", HOOK_IMPORTS);
            assert_eq!(calls, expected, "{linker:?} {inputs:?}");
        }
    }
}

/// wasm-ld roots only global NO_STRIP symbols, so a member extracted for
/// dead code keeps neither its constructors nor a local `used` static. bald
/// keeps that static only once the member is live.
#[test]
fn local_no_strip_does_not_make_archive_member_live() {
    let Some(w) = W::new(&[]) else { return };
    let lib = w.obj(
        "used_lib",
        "int dead_fn(void); int lib_func(void) { return 1; } int unused_lib_func(void) { return dead_fn(); }",
        &[],
    );
    let member = w.obj(
        "used_member",
        "extern void hook(int); int dead_fn(void) { return 2; } \
         __attribute__((used)) static int keepme[4] = {0x5eed1, 0x5eed2, 0x5eed3, 0x5eed4}; \
         __attribute__((constructor)) static void init(void) { hook(40); }",
        &[],
    );
    let archive = w.archive("libused.a", &[&lib, &member]);
    let keepme: Vec<u8> = [0x5eed1u32, 0x5eed2, 0x5eed3, 0x5eed4].iter().flat_map(|v| v.to_le_bytes()).collect();
    for (source, expected) in [
        ("int lib_func(void); int result(void) { return lib_func(); }", json!([1, []])),
        ("int lib_func(void), dead_fn(void); int result(void) { return lib_func() + dead_fn(); }", json!([3, [40]])),
    ] {
        let main = w.obj("used_main", source, &[]);
        let live = expected[1] != json!([]);
        for linker in [BALD, LLD] {
            let out = w.link(
                &[&main, &archive],
                &["--export=result", "--export=__wasm_call_ctors", "--allow-undefined"],
                linker,
            );
            let calls = execute_with(&out, "(e.__wasm_call_ctors(), [e.result(), calls])", HOOK_IMPORTS);
            assert_eq!(calls, expected, "{linker:?}");
            if !live || linker == BALD {
                let kept = read(&out).windows(keepme.len()).any(|window| window == keepme);
                assert_eq!(kept, live, "{linker:?}");
            }
        }
    }
}

/// As in wasm-ld, -u NAME extracts the archive member that defines NAME but
/// does not keep NAME alive for garbage collection.
#[test]
fn undefined_option_extracts_without_rooting() {
    let Some(w) = W::new(&[]) else { return };
    let caller = w.obj("u_caller", "int result(void) { return 42; }", &[]);
    let member = w.obj(
        "u_member",
        "int helper(void) { return 7; } \
         __attribute__((export_name(\"extracted\"))) int extracted(void) { return 21; }",
        &[],
    );
    let archive = w.archive("u.a", &[&member]);
    for inputs in [[&caller, &archive], [&caller, &member]] {
        for linker in [BALD, LLD] {
            let out = w.link(&inputs.map(String::as_str), &["--export=result", "-u", "helper"], linker);
            assert_eq!(execute(&out, "[e.result(), e.extracted()]"), json!([42, 21]), "{linker:?} {inputs:?}");
            assert!(!function_names(&out).values().any(|name| name == "helper"), "{linker:?} {inputs:?}");
        }
    }
}

#[test]
fn archive_member_order_with_multiple_unresolved_symbols() {
    let Some(w) = W::new(&[]) else { return };
    let caller =
        w.obj("caller", "extern int a(void),b(void),chosen(void); int result(void){return a()+b()+chosen();}", &[]);
    let a = w.obj("first", "__attribute__((weak,noinline)) int chosen(void){return 21;} int a(void){return 21;}", &[]);
    let b = w.obj("second", "__attribute__((weak,noinline)) int chosen(void){return 99;} int b(void){return 0;}", &[]);
    for (index, (members, expected)) in [([&a, &b], 42), ([&b, &a], 120)].into_iter().enumerate() {
        let archive = w.archive(&format!("order{index}.a"), &members.map(String::as_str));
        // Several members are eligible at once. A symbol index must retain
        // bald's member encounter order, including weak-definition choice.
        for roots in [&[][..], &["-ua", "-ub"], &["-ub", "-ua"]] {
            let out = w.link(&[&caller, &archive], &[&["--export=result"][..], roots].concat(), BALD);
            assert_eq!(execute(&out, "e.result()"), json!(expected), "{roots:?}");
        }
    }
}

#[test]
fn bsd_and_thin_archives() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("a", "extern int helper(void); int result(void) { return helper(); }", &[]);
    let b = w.obj("helper_with_a_long_member_name", "int helper(void) { return 42; }", &[]);
    for (style, flags) in [("bsd", &["--format=bsd", "rcs"][..]), ("thin", &["rcsT"])] {
        let archive = w.path(&format!("{style}.a"));
        w.ar(&[flags, &[&archive, &b]].concat());
        w.compare(&[&a, &archive], &["--export=result"], "e.result()", json!(42));
    }
}

/// Repeated inactive members exercise the shared archive fan-out without
/// requiring a large compiler workload. Only one helper is extracted.
#[test]
fn shared_archive_pool_extracts_one_of_many_members() {
    let Some(w) = W::new(&[]) else { return };
    let a = w.obj("a", "extern int helper(void); int result(void) { return helper(); }", &[]);
    let b = w.obj("b", "int helper(void) { return 42; }", &[]);
    let archive = w.path("many.a");
    w.ar(&[&["qc", archive.as_str()][..], &vec![b.as_str(); 70]].concat());
    for threads in ["--threads=1", "--threads=2"] {
        let out = w.link(&[&a, &archive], &["--export=result", threads], BALD);
        assert_eq!(execute(&out, "e.result()"), json!(42));
    }
}

/// wasm-ld keeps the weak definition it meets first. The second member
/// defines weak `value` before its reference to `other` extracts the first
/// member, and weak `data` after it, so `value` comes from the member
/// listed second and `data` from the one listed first. The same holds in
/// bitcode, native or not, where a module's functions precede its
/// variables, and against a native definition.
#[test]
fn equally_weak_definitions_keep_the_first_met() {
    let Some(w) = W::new(&[]) else { return };
    let sources = [
        (
            "first",
            "__attribute__((weak)) int value(void) { return 1; } \
             __attribute__((weak)) int data = 2; int other(void) { return 3; }",
        ),
        (
            "second",
            "__attribute__((weak)) int value(void) { return 10; } int other(void); \
             int use(void) { return other(); } int entry(void) { return 4; } \
             __attribute__((weak)) int data = 20;",
        ),
        (
            "main",
            "int entry(void); __attribute__((weak)) int value(void); \
             __attribute__((weak)) extern int data; \
             int result(void) { return entry() * 1000 + value() * 100 + data; }",
        ),
    ];
    let mut results = Vec::new();
    for bitcode in [&[][..], &["main"], &["first", "second"], &["second"], &["main", "first", "second"]] {
        let objects: BTreeMap<&str, String> = sources
            .iter()
            .map(|&(name, source)| {
                let lto = bitcode.contains(&name);
                let label = format!("weak_met_{name}{}", if lto { "_lto" } else { "" });
                (name, w.obj(&label, source, if lto { &["-flto"] } else { &[] }))
            })
            .collect();
        let (first, second, main) = (&objects["first"], &objects["second"], &objects["main"]);
        for members in [[first, second], [second, first]] {
            let archive = w.archive("weak_met.a", &members.map(String::as_str));
            for inputs in [
                vec![main.as_str(), &archive],
                vec![&archive, main],
                vec![main, "--start-lib", members[0], members[1], "--end-lib"],
            ] {
                let expected = execute(&w.link(&inputs, &["--export=result"], LLD), "e.result()");
                let out = w.link(&inputs, &["--export=result"], BALD);
                assert_eq!(execute(&out, "e.result()"), expected, "{bitcode:?} {inputs:?}");
                results.push(expected);
            }
        }
    }
    assert!(results.contains(&json!(5002)), "{results:?}");
}

/// Links each input order with every object native, then each in bitcode in
/// turn, then all in bitcode, against wasm-ld 23, and relinks both linkers'
/// -r output with wasm-ld. `lib` names the archive of `members` and
/// `start-lib` the members between --start-lib and --end-lib. Returns the
/// results.
fn lazy_variants(
    w: &W,
    prefix: &str,
    sources: &[(&str, &str)],
    members: &[&str],
    orders: &[&[&str]],
) -> BTreeSet<String> {
    let names: Vec<&str> = sources.iter().map(|(name, _)| *name).collect();
    let mut variants: Vec<Vec<&str>> = vec![vec![]];
    variants.extend(names.iter().map(|name| vec![*name]));
    variants.push(names.clone());
    let mut results = BTreeSet::new();
    for bitcode in &variants {
        let objects: BTreeMap<&str, String> = sources
            .iter()
            .map(|&(name, source)| {
                let lto = bitcode.contains(&name);
                let label = format!("{prefix}_{name}{}", if lto { "_lto" } else { "" });
                (name, w.obj(&label, source, if lto { &["-flto"] } else { &[] }))
            })
            .collect();
        let member_paths: Vec<&str> = members.iter().map(|m| objects[m].as_str()).collect();
        let archive = w.archive(&format!("{prefix}.a"), &member_paths);
        for order in orders {
            let mut inputs: Vec<&str> = Vec::new();
            for name in *order {
                match *name {
                    "lib" => inputs.push(&archive),
                    "start-lib" => {
                        inputs.push("--start-lib");
                        inputs.extend(&member_paths);
                        inputs.push("--end-lib");
                    }
                    name => inputs.push(&objects[name]),
                }
            }
            let expected = execute(&w.link(&inputs, &["--export=result"], LLD), "e.result()");
            let out = w.link(&inputs, &["--export=result"], BALD);
            assert_eq!(execute(&out, "e.result()"), expected, "{order:?} {bitcode:?}");
            for linker in [BALD, LLD] {
                let partial = w.partial(&inputs, &[], linker);
                let relinked = w.link(&[&partial], &["--export=result"], LLD);
                assert_eq!(execute(&relinked, "e.result()"), expected, "{linker:?} {order:?} {bitcode:?}");
            }
            results.insert(expected.to_string());
        }
    }
    results
}

/// wasm-ld meets the inputs in order: a strong reference to a name an
/// archive member offers extracts the member at once, so a weak definition
/// met later loses to it, while a weak definition met before the reference
/// replaces the lazy name and extracts nothing. A weak reference does not
/// extract.
#[test]
fn reference_extracts_before_a_later_weak_definition() {
    let Some(w) = W::new(&[]) else { return };
    let sources = [
        ("member", "int value(void) { return 1; } int data = 2;"),
        ("main", "int value(void); extern int data; int result(void) { return value() * 10 + data; }"),
        ("later", "__attribute__((weak)) int value(void) { return 3; } __attribute__((weak)) int data = 4;"),
        ("weakref", "__attribute__((weak)) int value(void); int maybe(void) { return value ? value() : 5; }"),
    ];
    let orders: &[&[&str]] = &[
        &["lib", "main", "later"],
        &["main", "lib", "later"],
        &["lib", "later", "main"],
        &["later", "lib", "main"],
        &["lib", "weakref", "later", "main"],
        &["weakref", "lib", "main", "later"],
        &["start-lib", "main", "later"],
    ];
    let results = lazy_variants(&w, "lazy_weak", &sources, &["member"], orders);
    assert_eq!(results, BTreeSet::from(["12".to_owned(), "34".to_owned()]));
}

/// `result` references `y`, then `x`. The second member, extracted for `y`,
/// defines `x` too, so wasm-ld never extracts the first member, which also
/// defines `x`, whether or not a weak `y` comes later.
#[test]
fn member_extracted_first_leaves_other_providers_lazy() {
    let Some(w) = W::new(&[]) else { return };
    let sources = [
        ("p", "int x(void) { return 10; }"),
        ("n", "int y(void) { return 1; } int x(void) { return 20; }"),
        ("main", "int y(void); int x(void); int result(void) { int a = y(); return a * 100 + x(); }"),
        ("later", "__attribute__((weak)) int y(void) { return 3; }"),
    ];
    let orders: &[&[&str]] = &[&["lib", "main"], &["lib", "main", "later"], &["start-lib", "main", "later"]];
    let results = lazy_variants(&w, "lazy_first", &sources, &["p", "n"], orders);
    assert_eq!(results, BTreeSet::from(["120".to_owned()]));
}

/// wasm-ld 23 keeps a bitcode weak definition met first and then writes an
/// invalid module when a native weak definition of the same function has
/// another signature. bald keeps the native definition in either order and
/// traps the bitcode module's mismatched call.
#[test]
fn weak_native_definition_wins_over_mismatched_bitcode() {
    let Some(w) = W::new(&[]) else { return };
    if !lto_helper() {
        return;
    }
    let bitcode = w.obj(
        "weak_sig_bitcode",
        "__attribute__((weak)) int f(int x){return x+1;} int narrow(void){return f(1);}",
        &["-flto"],
    );
    let native = w.obj(
        "weak_sig_native",
        "__attribute__((weak)) long long f(long long x,int y){return x+y+100;} int wide(void){return (int)f(1,2);}",
        &[],
    );
    let expression = "[(()=>{try{return e.narrow()}catch(_){return \"trap\"}})(),e.wide()]";
    for order in [[&bitcode, &native], [&native, &bitcode]] {
        let out = w.link(&order.map(String::as_str), &["--export=narrow", "--export=wide"], BALD);
        assert_eq!(execute(&out, expression), json!(["trap", 103]), "{order:?}");
    }
}
