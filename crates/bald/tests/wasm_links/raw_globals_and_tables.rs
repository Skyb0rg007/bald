//! Globals and tables of raw objects: typed references, initializer order and
//! weak function references.

use bald_test_support_wasm_objects::{
    I32_RESULT, Linker, Object, PAD, Scratch, cat, execute, insert_section, is_custom, name, parts, relocate, symbols,
    traps, u, write,
};
use std::collections::BTreeSet;

const TYPES: &[&[u8]] = &[b"\x60\0\x01\x7e", I32_RESULT];

#[test]
fn types_used_only_by_globals_and_tables_survive_pruning() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let features: &[&str] = &["reference-types"];
    for ty in [&b"\x63\x01\0"[..], b"\x70\0"] {
        let globals = [("value", ty, &b"\xd0\x01\x0b"[..])];
        let obj = t.object("typed-null", &Object { types: TYPES, globals: &globals, features, ..Object::default() });
        let out = t.link(&[obj], &["--export=value"], "out.wasm");
        assert_eq!(execute(&out, "e.value.value === null", "{}"), true, "{ty:x?}");
    }
    let obj = t.object("typed-table", &Object { types: TYPES, features, ..Object::default() });
    insert_section(&obj, 1, 4, cat(&[b"\x01", b"\x63\x01\0\x01"]));
    symbols(&obj, &[cat(&[b"\x05\0\0", &name("table")])]);
    let out = t.link(std::slice::from_ref(&obj), &["--export=table"], "out.wasm");
    assert_eq!(execute(&out, "e.table.get(0) === null", "{}"), true);
    let table_provider = t.link(&[obj], &["--export=table"], "table-provider.wasm");
    let globals = [("value", &b"\x63\x01\0"[..], &b"\xd0\x01\x0b"[..])];
    let obj = t.object("global-provider", &Object { types: TYPES, globals: &globals, ..Object::default() });
    let global_provider = t.link(&[obj], &["--export=value"], "global-provider.wasm");
    for (kind, ty, provider, field) in
        [(2, &b"\x63\x01\0"[..], global_provider, "value"), (5, b"\x63\x01\0\x01", table_provider, "table")]
    {
        let imports = [("host", kind, "env", "host", ty)];
        let obj = t.object("typed-import", &Object { types: TYPES, imports: &imports, ..Object::default() });
        let out = t.link(&[obj], &["--allow-undefined"], "out.wasm");
        let path = serde_json::to_string(provider.to_str().unwrap()).unwrap();
        let host = format!(
            "{{env:{{host:new WebAssembly.Instance(new WebAssembly.Module(require(\"fs\").readFileSync({path}))).exports.{field}}}}}"
        );
        assert_eq!(execute(&out, "true", &host), true, "import kind {kind}");
    }
}

#[test]
fn resolved_global_initializers_follow_their_dependencies() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let seed: &[_] = &[("seed", 2, "env", "seed", &b"\x7f\0"[..])];
    let a = t.object(
        "consumer",
        &Object { imports: seed, globals: &[("value", b"\x7f\0", b"\x23\0\x0b")], ..Object::default() },
    );
    let b = t.object("provider", &Object { globals: &[("seed", b"\x7f\0", b"\x41\x2a\x0b")], ..Object::default() });
    for objects in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
        for partial in [false, true] {
            let inputs = if partial { vec![t.link(&objects, &["-r"], "globals.o")] } else { objects.to_vec() };
            let out = t.link(&inputs, &["--export=value"], "out.wasm");
            assert_eq!(execute(&out, "e.value.value", "{}"), 42, "partial {partial}, first {:?}", objects[0]);
        }
    }
    let b = t.object(
        "cycle",
        &Object {
            imports: &[("value", 2, "env", "value", b"\x7f\0")],
            globals: &[("seed", b"\x7f\0", b"\x23\0\x0b")],
            ..Object::default()
        },
    );
    assert!(t.link_error(&[a, b], &["--export=value"]).contains("cyclic global initializer"));
    let initializers: Vec<_> = (0..300).map(|i| cat(&[b"\x23", &u(i), b"\x0b"])).collect();
    let labels: Vec<_> = (0..300).map(|i| format!("g{i}")).collect();
    let globals: Vec<_> =
        labels.iter().zip(&initializers).map(|(l, i)| (l.as_str(), &b"\x7f\0"[..], i.as_slice())).collect();
    let chain = t.object("chain", &Object { imports: seed, globals: &globals, ..Object::default() });
    let b = t.object("chain-seed", &Object { globals: &[("seed", b"\x7f\0", b"\x41\x2a\x0b")], ..Object::default() });
    let out = t.link(&[chain, b], &["--export=g299"], "out.wasm");
    assert_eq!(execute(&out, "e.g299.value", "{}"), 42);
}

#[test]
fn weak_undefined_function_references_bind_trap_stubs() {
    let Some(t) = Scratch::new(&[], false) else { return };
    for global in [true, false] {
        let globals: &[(&str, &[u8], &[u8])] = if global { &[("value", b"\x70\0", b"\xd2\0\x0b")] } else { &[] };
        let elements: &[&[u8]] = if global { &[] } else { &[b"\x05\x70\x01\xd2\0\x0b"] };
        let obj = t.object(
            "weak-index",
            &Object {
                types: &[I32_RESULT],
                imports: &[("missing", 0, "env", "missing", b"\0")],
                globals,
                elements,
                features: &["gc", "reference-types"],
                ..Object::default()
            },
        );
        let weak: Vec<_> = parts(&obj)
            .into_iter()
            .map(|(k, p)| if is_custom(k, &p, "linking") { (k, replace(&p, &u(0xd0), &u(0xd1))) } else { (k, p) })
            .collect();
        write(&obj, &weak);
        let flags: &[&str] = if global { &["--export=value"] } else { &[] };
        let out = t.link(&[obj], flags, "out.wasm");
        if global {
            assert!(traps(&out, "e.value.value()", "{}"));
        } else {
            assert_eq!(execute(&out, "true", "{}"), true);
        }
    }
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at..].starts_with(from) {
            out.extend_from_slice(to);
            at += from.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

/// An unrelocated padded `global.get` shrinks before the address field; the
/// GLOBAL indices follow synthetic and imported globals.
#[test]
fn retained_global_address_relocations_are_emitted_and_relinked() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let initializer = cat(&[b"\x23", PAD, b"\x41", PAD, b"\x6a\x0b"]);
    let obj = t.object(
        "global-address",
        &Object {
            imports: &[("seed", 2, "env", "seed", b"\x7f\0")],
            globals: &[("ptr", b"\x7f\0", &initializer)],
            data: &[(Some("data"), ".data", 0, b"X", false)],
            features: &["extended-const"],
            ..Object::default()
        },
    );
    relocate(&obj, 6, &[b"\x04\x0a\x02\0"]);
    let out = t.link(&[obj], &["--export=ptr", "--emit-relocs"], "out.wasm");
    assert!(parts(&out).iter().any(|(k, p)| is_custom(*k, p, "reloc.GLOBAL")));
    assert!(execute(&out, "e.ptr.value", "{env:{seed:0}}").as_u64().unwrap() > 0);
    // Relinking at a different data address must recompute the initializer.
    // Object inputs support function exports; remove final-module export rows.
    let kept: Vec<_> = parts(&out).into_iter().filter(|(k, _)| *k != 7).collect();
    write(&out, &kept);
    let partial = t.link(&[out], &["-r"], "retained.o");
    let out = t.link(&[partial], &["--export=ptr", "--global-base=131072"], "out.wasm");
    assert_eq!(execute(&out, "e.ptr.value", "{env:{seed:0}}"), 131072);
}

/// Repeated with the same cache and output, to exercise proven plans.
#[test]
fn global_relocations_do_not_keep_placeholder_symbols_live() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let initializer = cat(&[b"\x23", PAD, b"\x0b"]);
    let obj = t.object(
        "global-target",
        &Object {
            imports: &[("unused", 2, "env", "unused", b"\x7f\0"), ("actual", 2, "env", "actual", b"\x7f\0")],
            globals: &[("value", b"\x7f\0", &initializer)],
            ..Object::default()
        },
    );
    symbols(
        &obj,
        &[
            cat(&[b"\x02", &u(0x50), b"\0", &name("unused")]),
            cat(&[b"\x02", &u(0x50), b"\x01", &name("actual")]),
            cat(&[b"\x02\0\x02", &name("value")]),
        ],
    );
    relocate(&obj, 6, &[b"\x07\x04\x01"]);
    for threads in [&[][..], &["--threads=8"]] {
        let flags = [&["--export=value", "--incremental"], threads].concat();
        for _ in 0..2 {
            let (out, _) = t.warm(std::slice::from_ref(&obj), &flags, &format!("global-target{}", threads.len()));
            assert_eq!(execute(&out, "e.value.value", "{env:{actual:42}}"), 42, "{flags:?}");
        }
    }
}

#[test]
fn global_type_relocations_keep_their_target_type() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let initializer = cat(&[b"\xd0", PAD, b"\x0b"]);
    let obj = t.object(
        "global-type",
        &Object { types: TYPES, globals: &[("value", b"\x70\0", &initializer)], ..Object::default() },
    );
    relocate(&obj, 6, &[b"\x06\x04\x01"]);
    for partial in [false, true] {
        let objects =
            if partial { vec![t.link(std::slice::from_ref(&obj), &["-r"], "types.o")] } else { vec![obj.clone()] };
        let out = t.link(&objects, &["--export=value"], "out.wasm");
        assert_eq!(execute(&out, "e.value.value === null", "{}"), true, "partial {partial}");
    }
}

/// LLVM 23's `global.get` relocation and reordering do not preserve this
/// producer extension, so only bald's own repeated partial links are checked,
/// without treating invalid reference output as an oracle.
#[test]
fn padded_initializer_dependencies_survive_repeated_partial_links() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let initializer = cat(&[b"\x23", PAD, b"\x0b"]);
    let consumer = t.object(
        "consumer",
        &Object {
            imports: &[("seed", 2, "env", "seed", b"\x7f\0")],
            globals: &[("value", b"\x7f\0", &initializer)],
            ..Object::default()
        },
    );
    relocate(&consumer, 6, &[b"\x07\x04\0"]);
    let provider = t.object(
        "provider",
        &Object {
            globals: &[("decoy", b"\x7f\0", b"\x41\x33\x0b"), ("seed", b"\x7f\0", b"\x41\x2a\x0b")],
            ..Object::default()
        },
    );
    for depth in 0..3 {
        for inputs in [[consumer.clone(), provider.clone()], [provider.clone(), consumer.clone()]] {
            let objects = t.partials(&inputs, &vec![Linker::Bald; depth]);
            let out = t.link(&objects, &["--export=value"], "final.wasm");
            assert_eq!(execute(&out, "e.value.value", "{}"), 42, "depth {depth}, first {:?}", inputs[0]);
            let exports = execute(&out, "WebAssembly.Module.exports(m).map(x=>x.name)", "{}");
            let names: Vec<_> = exports.as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
            assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), names.len(), "{exports}");
        }
    }
}

/// A PIC module's function reference to an undefined symbol, in a global
/// initializer or an element segment, imports a real function.
#[test]
fn pic_function_references_import_real_functions() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let host = "{env:{host:()=>42,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:1}),\
                __stack_pointer:new WebAssembly.Global({value:\"i32\",mutable:true},0),\
                __indirect_function_table:new WebAssembly.Table({initial:8,element:\"anyfunc\"})}}";
    for global in [true, false] {
        let globals: &[(&str, &[u8], &[u8])] = if global { &[("value", b"\x70\0", b"\xd2\0\x0b")] } else { &[] };
        let elements: &[&[u8]] = if global { &[] } else { &[b"\x05\x70\x01\xd2\0\x0b"] };
        let features: &[&str] = if global { &[] } else { &["gc", "reference-types"] };
        let obj = t.object(
            "reference",
            &Object {
                types: &[I32_RESULT],
                imports: &[("host", 0, "env", "host", b"\0")],
                globals,
                elements,
                features,
                ..Object::default()
            },
        );
        let out = t.link(&[obj], &["--shared", "--allow-undefined", "--no-gc-sections"], "out.wasm");
        let imports = execute(&out, "WebAssembly.Module.imports(m)", host);
        let function = serde_json::json!({"module": "env", "name": "host", "kind": "function"});
        assert!(imports.as_array().unwrap().contains(&function), "global {global}: {imports}");
    }
}

/// A typed function reference in a global keeps its signature when the
/// provider's differs: a warning (an error with `--fatal-warnings`), and a
/// trap when called.
#[test]
fn typed_global_function_references_recover_from_signature_mismatches() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "global",
        &Object {
            types: &[I32_RESULT],
            imports: &[("host", 0, "env", "host", b"\0")],
            globals: &[("value", b"\x64\0\0", b"\xd2\0\x0b")],
            features: &["gc", "reference-types"],
            ..Object::default()
        },
    );
    let provider = t.object(
        "provider",
        &Object { types: &[b"\x60\x01\x7f\x01\x7f"], functions: &[("host", 0, b"\0\x20\0\x0b")], ..Object::default() },
    );
    let objects = [obj, provider];
    let error = t.link_error(&objects, &["--export=value", "--fatal-warnings"]);
    assert!(error.contains("function signature mismatch"), "{error}");
    let out = t.link(&objects, &["--export=value"], "out.wasm");
    assert!(traps(&out, "e.value.value()", "{}"));
}
