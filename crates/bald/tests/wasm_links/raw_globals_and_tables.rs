//! Globals and tables of raw objects: typed references, initializer order and
//! weak function references.

use bald_test_support_wasm_objects::{
    I32_RESULT, Object, Scratch, cat, execute, insert_section, is_custom, name, parts, symbols, traps, u, write,
};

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
