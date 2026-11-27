#![cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::harness::{W, execute_with, export_kinds, run_command};
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::{Linker, blob, cat, name, parts, read_u, section, u};
use bald_test_support_wasm_reader::function_names;
use serde_json::{Value, json};

const MAGIC: &[u8] = b"\0asm\x01\0\0\0";

/// An object holding only a linking section with `symbols` (count included).
fn linking_only(path: &Path, symbols: &[u8]) {
    let linking = cat(&[&name("linking"), b"\x02\x08", &u(symbols.len() as u32), symbols]);
    std::fs::write(path, cat(&[MAGIC, &section(0, &linking)])).unwrap();
}

/// Independently varying size and alignment and reversed input order
/// exercise losing declarations as well as both allocation paths.
#[test]
fn many_common_symbols_keep_maxima_and_allocation_order() {
    let Some(t) = W::new() else { return };
    for count in [8usize, 9, 64] {
        let names: Vec<_> = (0..count).map(|i| format!("common{i:03}")).collect();
        let orders = [[&names[3..], &names[..3]].concat(), names.iter().rev().cloned().collect::<Vec<_>>()];
        let specs: [BTreeMap<&str, (u32, u32)>; 2] = [
            names.iter().enumerate().map(|(i, n)| (n.as_str(), (1 + i as u32 % 5, i as u32 % 3))).collect(),
            names.iter().enumerate().map(|(i, n)| (n.as_str(), (16 + i as u32 % 7, (i as u32 + 1) % 6))).collect(),
        ];
        let objects: Vec<PathBuf> = orders
            .iter()
            .enumerate()
            .map(|(index, order)| {
                let mut symbols = u(count as u32);
                for symbol in order {
                    let (size, alignment) = specs[index][symbol.as_str()];
                    symbols.extend(cat(&[b"\x01\x03", &name(symbol), &u(size), &u(alignment)]));
                }
                let obj = t.path(&format!("commons-{count}-{index}.o"));
                linking_only(&obj, &symbols);
                obj
            })
            .collect();
        for first in [0, 1] {
            let inputs = vec![objects[first].clone(), objects[1 - first].clone()];
            let mut expected = BTreeMap::new();
            // After the stack, which comes first.
            let mut end = 65536u32;
            for symbol in &orders[first] {
                let size = specs[0][symbol.as_str()].0.max(specs[1][symbol.as_str()].0);
                let alignment = 1 << specs[0][symbol.as_str()].1.max(specs[1][symbol.as_str()].1);
                end = end.div_ceil(alignment) * alignment;
                expected.insert(symbol.as_str(), end);
                end += size;
            }
            let expression = format!(
                "[{},e.__data_end.value]",
                names.iter().map(|n| format!("e.{n}.value")).collect::<Vec<_>>().join(",")
            );
            let mut values: Vec<_> = names.iter().map(|n| json!(expected[n.as_str()])).collect();
            values.push(json!(end));
            for stage in [inputs.clone(), vec![t.partial(&inputs, &[], Linker::Bald)]] {
                let out = t.link(&stage, &["--export-all"], Linker::Bald);
                assert_eq!(execute_with(&out, &expression, "{}"), Value::Array(values.clone()), "{count} {first}");
                let zero = "new Uint8Array(e.memory.buffer,65536,e.__data_end.value-65536).every(x=>x===0)";
                assert_eq!(execute_with(&out, zero, "{}"), true);
            }
        }
    }
}

#[test]
fn common_and_absolute_symbols() {
    let Some(t) = W::new() else { return };
    let symbol_object = |file: &str, flags: u32, rest: &[u8]| {
        let path = t.path(file);
        linking_only(&path, &cat(&[b"\x01\x01", &u(flags), b"\x06shared", rest]));
        path
    };
    let a = t.obj(
        "a",
        "extern int shared[16]; int result(void) { shared[15]=42; return shared[15]+((unsigned long)shared%64); }",
        &[],
    );
    let b = symbol_object("small.o", 3, &cat(&[&u(4), b"\x02"]));
    let c = symbol_object("large.o", 3, &cat(&[&u(64), b"\x06"]));
    // The system LLVM predates common-symbol metadata; no LLVM index is needed.
    let archive = t.path("common.a");
    let member = std::fs::read(&c).unwrap();
    let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "large.o/", 0, 0, 0, "644", member.len());
    let padding: &[u8] = if member.len() % 2 == 1 { b"\n" } else { b"" };
    std::fs::write(&archive, cat(&[b"!<arch>\n", header.as_bytes(), &member, padding])).unwrap();
    let objects = vec![a.clone(), b, c];
    for inputs in [objects.clone(), vec![t.partial(&objects, &[], Linker::Bald)]] {
        let out = t.link(&inputs, &["--export=result", "--export=shared"], Linker::Bald);
        assert_eq!(execute_with(&out, "[e.result(),e.shared.value%64]", "{}"), json!([42, 0]));
    }
    let out = t.link(&[a, archive], &["--export=result"], Linker::Bald);
    assert_eq!(execute_with(&out, "e.result()", "{}"), 42);
    let d = symbol_object("absolute.o", 0x200, &cat(&[&u(0xffffffff), &u(42), b"\0"]));
    let a = t.obj("address", "extern char shared; int result(void) { return (unsigned long)&shared; }", &[]);
    let objects = vec![a, d];
    for inputs in [objects.clone(), vec![t.partial(&objects, &[], Linker::Bald)]] {
        assert_eq!(execute_with(&t.link(&inputs, &["--export=result"], Linker::Bald), "e.result()", "{}"), 42);
    }
}

#[test]
fn forced_archive_symbol_and_conditional_export() {
    let Some(t) = W::with(&["llvm-ar"]) else { return };
    let a = t.obj("a", "int result(void) { return 42; }", &[]);
    let b = t.obj("b", "int helper(void) { return 21; }", &[]);
    let archive = t.archive("force.a", &[b]);
    let flags = ["--export=result", "-uhelper", "--export-if-defined=helper"];
    t.compare_with(&[a, archive], &flags, "[e.result(),e.helper()]", json!([42, 21]), "{}");
}

/// Both aliases name function zero. The first is weak and resolves to a
/// strong definition elsewhere; the second keeps this object's body. Current
/// wasm-ld retains the original body for a direct export. A partial link
/// drops names attached to the losing first alias, leaving the separately
/// named result available to the final link. Bald retains every explicit
/// name; wasm-ld stores only the last export_name for one function. Both must
/// bind the original body.
#[test]
fn explicit_export_resolves_first_function_alias() {
    let Some(t) = W::new() else { return };
    let symbols = cat(&[b"\x02\0\x01\0", &name("first_alias"), b"\0\0\0", &name("result")]);
    let obj = t.path("export_alias.o");
    let provider = t.obj("strong_alias", "int first_alias(void){return 77;}", &[]);
    for count in [1, 9] {
        let exports: Vec<_> = (0..count).map(|i| cat(&[&name(&format!("explicit_alias{i}")), b"\0\0"])).collect();
        std::fs::write(
            &obj,
            cat(&[
                MAGIC,
                &section(1, b"\x01\x60\0\x01\x7f"),
                &section(3, b"\x01\0"),
                &section(7, &cat(&[&u(count), &exports.concat()])),
                &section(10, &cat(&[b"\x01", &blob(b"\0\x41\x2a\x0b")])),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
            ]),
        )
        .unwrap();
        for linker in LINKERS {
            let partial = t.path(&format!("export_alias.{linker:?}.o"));
            let result = run_command(linker.command().arg("-r").arg(&obj).arg(&provider).arg("-o").arg(&partial));
            assert!(result.ok(), "{}", result.stderr);
            for (inputs, merged) in [(vec![obj.clone(), provider.clone()], false), (vec![partial.clone()], true)] {
                let out = t.link(&inputs, &["--export=result"], linker);
                let actual = execute_with(
                    &out,
                    "Object.entries(e).filter(([k,v])=>typeof v==='function').map(([k,v])=>[k,v()])",
                    "{}",
                );
                let expected = if merged {
                    json!([["result", 42]])
                } else {
                    let indices = if linker == Linker::Bald { 0..count } else { count - 1..count };
                    Value::Array(indices.map(|i| json!([format!("explicit_alias{i}"), 42])).collect())
                };
                assert_eq!(actual, expected, "{count} {linker:?} merged {merged}");
            }
        }
    }
}

/// The number of function bodies in `path`.
fn functions(path: &Path) -> u32 {
    parts(path).into_iter().find(|(kind, _)| *kind == 10).map_or(0, |(_, code)| read_u(&code, 0).0)
}

#[test]
fn local_no_strip_retention_policy() {
    let Some(t) = W::new() else { return };
    for flags in [2u32, 0x80, 0x82, 0xa2] {
        let symbols = cat(&[
            b"\x03\0\0\0",
            &name("result"),
            b"\0",
            &u(flags),
            b"\x01",
            &name("keep"),
            b"\0\x02\x02",
            &name("dead"),
        ]);
        let obj = t.path("retain.o");
        std::fs::write(
            &obj,
            cat(&[
                MAGIC,
                &section(1, b"\x01\x60\0\x01\x7f"),
                &section(3, b"\x03\0\0\0"),
                &section(
                    10,
                    &cat(&[b"\x03", &blob(b"\0\x41\x2a\x0b"), &blob(b"\0\x41\x07\x0b"), &blob(b"\0\x41\x09\x0b")]),
                ),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
            ]),
        )
        .unwrap();
        for inputs in [vec![obj.clone()], vec![t.partial(std::slice::from_ref(&obj), &[], Linker::Bald)]] {
            for strip in [&[][..], &["--strip-all"]] {
                let out = t.link(&inputs, &[&["--export=result"], strip].concat(), Linker::Bald);
                assert_eq!(execute_with(&out, "e.result()", "{}"), 42);
                assert_eq!(functions(&out), if flags & 0x80 != 0 { 2 } else { 1 }, "{flags:#x} {strip:?}");
            }
            // Without garbage collection, __wasm_call_ctors stays too, as in
            // wasm-ld.
            let out = t.link(&inputs, &["--export=result", "--no-gc-sections"], Linker::Bald);
            assert_eq!(functions(&out), 4, "{flags:#x}");
        }
        // Global NO_STRIP agrees with LLD. Local NO_STRIP deliberately
        // retains in bald even though wasm-ld drops it.
        let out = t.link(std::slice::from_ref(&obj), &["--export=result"], Linker::Lld);
        assert_eq!(functions(&out), if flags == 0x80 { 2 } else { 1 }, "{flags:#x}");
    }
}

#[test]
fn function_names_preserve_first_alias_and_debug_override() {
    let Some(t) = W::new() else { return };
    let symbols = cat(&[b"\x03\0\0\0", &name("first_alias"), b"\0\0\0", &name("result"), b"\0\0\x01", &name("dead")]);
    let base = cat(&[
        MAGIC,
        &section(1, b"\x01\x60\0\x01\x7f"),
        &section(3, b"\x02\0\0"),
        &section(10, &cat(&[b"\x02", &blob(b"\0\x41\x2a\x0b"), &blob(b"\0\x41\0\x0b")])),
        &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
    ]);
    for debug in [false, true] {
        let obj = t.path("aliases.o");
        let names = section(1, &cat(&[b"\x02\0", &name("debug_result"), b"\x01", &name("debug_dead")]));
        let extra = if debug { section(0, &cat(&[&name("name"), &names])) } else { Vec::new() };
        std::fs::write(&obj, cat(&[&base, &extra])).unwrap();
        let out = t.link(&[obj], &["--export=result"], Linker::Bald);
        assert_eq!(execute_with(&out, "e.result()", "{}"), 42);
        // The actual name subsection, not linking symbols or exports.
        let expected = if debug { "debug_result" } else { "first_alias" };
        assert_eq!(function_names(&std::fs::read(&out).unwrap()), [(0, expected.to_owned())], "debug {debug}");
    }
}

#[test]
fn conflicting_export_names() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "__attribute__((export_name(\"same\"))) int one(void) { return 1; }", &[]);
    let b = t.obj("b", "__attribute__((export_name(\"same\"))) int two(void) { return 2; }", &[]);
    let p = t.try_link(Linker::Bald, &[a, b], &[], &t.path("bad.wasm"));
    assert!(!p.ok());
    assert!(p.stderr.contains("conflicting export name"), "{}", p.stderr);
}

/// wasm-ld exports a function with an export name under that name alone, so
/// two functions can swap names.
#[test]
fn export_name_replaces_the_symbol_name() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "renamed",
        "__attribute__((export_name(\"pretty\"))) int ugly(void) { return 7; }\
         __attribute__((export_name(\"b\"))) int a(void) { return 1; }\
         __attribute__((export_name(\"a\"))) int b(void) { return 2; }",
        &[],
    );
    let expected = json!([["a", "b", "memory", "pretty"], 7, 2, 1]);
    t.compare_with(&[a], &[], "[Object.keys(e).sort(), e.pretty(), e.a(), e.b()]", expected, "{}");
}

/// `--export`, `--export-if-defined` and `--export-all` do not export it
/// under its symbol name either.
#[test]
fn export_name_replaces_the_symbol_name_named_by_export_flags() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "renamed_flags",
        "__attribute__((export_name(\"pretty\"))) int ugly(void) { return 7; } int other(void) { return 2; }",
        &[],
    );
    for flag in ["--export=ugly", "--export-if-defined=ugly", "--export-all"] {
        let expression = "[Object.keys(e).includes('ugly'), e.pretty()]";
        t.compare_with(std::slice::from_ref(&a), &[flag], expression, json!([false, 7]), "{}");
    }
}

/// An export can name the non-PIC `__stack_pointer`, used or not, and
/// `__indirect_function_table` when the module has a table, as in wasm-ld.
#[test]
fn exports_name_the_stack_pointer_and_table() {
    let Some(t) = W::new() else { return };
    let framed = t.obj(
        "sp_framed",
        "int f(int i) { volatile char b[64]; b[i] = i; return b[i]; } int (*fp)(int) = f; int g(void) { return fp(3); }",
        &[],
    );
    let leaf = t.obj("sp_leaf", "int f(int x) { return x + 1; }", &[]);
    for (obj, is_leaf) in [(&framed, false), (&leaf, true)] {
        for option in ["--export", "--export-if-defined"] {
            let flags = [
                "--export=f".to_owned(),
                format!("{option}=__stack_pointer"),
                format!("{option}=__indirect_function_table"),
            ];
            let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
            let out = t.path("exports.wasm");
            let seen: Vec<_> = LINKERS
                .iter()
                .map(|&linker| {
                    let p = t.try_link(linker, std::slice::from_ref(obj), &flags, &out);
                    p.ok().then(|| export_kinds(&out))
                })
                .collect();
            assert_eq!(seen[0], seen[1], "{obj:?} {option}");
            assert_eq!(seen[0].is_none(), is_leaf && option == "--export", "{obj:?} {option}");
            if let Some(names) = &seen[0] {
                assert!(names.iter().any(|n| n == "__stack_pointer:global"), "{names:?}");
            }
        }
    }
}

/// Current wasm-ld's non-PIC `__stack_pointer` has default visibility:
/// `--export-dynamic` exports it as `--export-all` does, used or not, but
/// only when the inputs allow mutable globals; it is defined either way.
#[test]
fn export_dynamic_and_export_all_export_the_stack_pointer() {
    let Some(t) = W::new() else { return };
    for cflags in [&[][..], &["-mno-mutable-globals"]] {
        let leaf = t.obj("sp_export_leaf", "int f(int x) { return x + 1; }", cflags);
        for flags in [&["--export-dynamic"][..], &["--export-all"], &["--export-dynamic", "--export=__stack_pointer"]] {
            if !cflags.is_empty() && flags.contains(&"--export=__stack_pointer") {
                continue;
            }
            let all = [&["--export=f"], flags].concat();
            let seen: Vec<_> = LINKERS
                .iter()
                .map(|&linker| export_kinds(&t.link(std::slice::from_ref(&leaf), &all, linker)))
                .collect();
            for names in &seen {
                assert_eq!(
                    names.iter().any(|n| n == "__stack_pointer:global"),
                    cflags.is_empty(),
                    "{cflags:?} {flags:?}"
                );
            }
            assert_eq!(seen[0], seen[1], "{cflags:?} {flags:?}");
        }
    }
}

/// wasm-ld exports `__wasm_call_ctors` only when asked, even when code (a
/// reactor's `_initialize`) calls it.
#[test]
fn reactor_initialize_keeps_constructors_hidden() {
    let Some(t) = W::new() else { return };
    let reactor = t.obj(
        "reactor",
        "int n; __attribute__((constructor)) static void init(void) { n += 1; }\
         extern void __wasm_call_ctors(void);\
         void _initialize(void) { __wasm_call_ctors(); } int get(void) { return n; }",
        &[],
    );
    for (extra, keys) in [
        (&[][..], json!(["_initialize", "get", "memory"])),
        (&["--export=__wasm_call_ctors"], json!(["__wasm_call_ctors", "_initialize", "get", "memory"])),
    ] {
        let flags = [&["--export=get", "--export=_initialize"], extra].concat();
        let expression = "[Object.keys(e).sort(), (e._initialize(), e.get())]";
        t.compare_with(std::slice::from_ref(&reactor), &flags, expression, json!([keys, 1]), "{}");
    }
}

#[test]
fn command_destructor_wrapper() {
    let Some(t) = W::new() else { return };
    let a =
        t.obj("a", "volatile int x; void __wasm_call_dtors(void) { x+=21; } int result(int n) { return x+n; }", &[]);
    t.compare_with(&[a], &["--export=result"], "[e.result(0),e.result(0),e.result(0)]", json!([0, 21, 42]), "{}");
}

#[test]
fn unused_unsupported_archive_member() {
    let Some(t) = W::with(&["llvm-ar"]) else { return };
    let a = t.obj("a", "extern int helper(void); int result(void) { return helper(); }", &[]);
    let b = t.obj("b", "int helper(void) { return 42; }", &[]);
    let c = t.obj("unsupported", "int unused(void) { return 0; }", &["--target=wasm64-unknown-unknown"]);
    let archive = t.archive("liblazy.a", &[c, b]);
    assert_eq!(execute_with(&t.link(&[a, archive], &["--export=result"], Linker::Bald), "e.result()", "{}"), 42);
}
