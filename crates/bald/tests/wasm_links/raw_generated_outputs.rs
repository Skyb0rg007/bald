//! Raw objects whose outputs bald generates sections, exports and dynamic
//! relocations for: their collisions and widths.

use bald_test_support_wasm_objects::{I32_RESULT, Object, Scratch, execute, relocate};
use serde_json::json;

#[test]
fn tls_dynamic_relocations_check_the_field_width() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "tls",
        &Object {
            data: &[(Some("tls"), ".tdata", 6, b"\0\0\0\0KEEP", false), (Some("x"), ".data", 0, b"\x07\0\0\0", false)],
            features: &["memory64", "atomics", "bulk-memory", "mutable-globals"],
            memory64: true,
            ..Object::default()
        },
    );
    // DATA count, flags, i64.const 0/end, length: the first field is at 6.
    relocate(&obj, 11, &[b"\x05\x06\x01\0"]);
    let flags = ["-mwasm64", "--shared", "--shared-memory", "-Bsymbolic", "--no-gc-sections"];
    let error = t.link_error(&[obj], &[&flags[..], &["--export=__wasm_init_tls", "--max-memory=262144"]].concat());
    assert!(error.contains("dynamic data relocation width does not match memory width"), "{error}");
}

/// Map offsets of a PIC module count the passive literal segment before
/// active data; symbols are nested beneath their input-contribution rows.
#[test]
fn pic_map_offsets_follow_literal_passive_data() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "map",
        &Object {
            data: &[(None, ".rodata.literal", 4, b"literal", true), (Some("x"), ".data", 0, b"MAP!", false)],
            ..Object::default()
        },
    );
    let report = t.path("out.map");
    let map = format!("--Map={}", report.display());
    let out = t.link(&[obj], &["--shared", "--export=x", &map], "out.wasm");
    let report = std::fs::read_to_string(report).unwrap();
    let row = report.lines().find(|line| line.split_whitespace().skip(3).eq(["x"])).unwrap();
    let offset = usize::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap();
    assert_eq!(&std::fs::read(out).unwrap()[offset..offset + 4], b"MAP!", "{row}");
}

/// LLD 23 emits an invalid module here; bald rejects the collision before
/// publishing.
#[test]
fn generated_exports_cannot_duplicate_user_export_names() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "collision",
        &Object { types: &[I32_RESULT], functions: &[("memory", 0, b"\0\x41\x2a\x0b")], ..Object::default() },
    );
    let error = t.link_error(&[obj], &["--export=memory"]);
    assert!(error.contains("conflicting export name: memory"), "{error}");
}

#[test]
fn memory_export_aliases_cannot_replace_generated_exports() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "alias",
        &Object { types: &[I32_RESULT], functions: &[("answer", 0, b"\0\x41\x2a\x0b")], ..Object::default() },
    );
    let objects = std::slice::from_ref(&obj);
    for (alias, flags) in [
        ("__indirect_function_table", &["--export-table"][..]),
        ("__indirect_function_table", &["--export-all", "--export-table"]),
        ("__wasm_call_ctors", &["--export=__wasm_call_ctors"]),
        ("__wasm_call_ctors", &["--export-all"]),
        ("__wasm_call_ctors", &["--entry=__wasm_call_ctors"]),
    ] {
        let memory = format!("--export-memory={alias}");
        let error = t.link_error(objects, &[&[memory.as_str()][..], flags].concat());
        assert!(error.contains(&format!("conflicting export name: {alias}")), "{alias} {flags:?}: {error}");
    }
    for alias in ["__indirect_function_table", "__wasm_call_ctors"] {
        let out = t.link(objects, &[&format!("--export-memory={alias}")], "out.wasm");
        assert_eq!(execute(&out, "WebAssembly.Module.exports(m)", "{}"), json!([{"name": alias, "kind": "memory"}]));
    }
    let out = t.link(objects, &["--export-memory=heap", "--export-table", "--export=__wasm_call_ctors"], "out.wasm");
    let mut exports: Vec<String> = execute(&out, "WebAssembly.Module.exports(m)", "{}")
        .as_array()
        .unwrap()
        .iter()
        .map(|export| format!("{}:{}", export["name"].as_str().unwrap(), export["kind"].as_str().unwrap()))
        .collect();
    exports.sort();
    assert_eq!(exports, ["__indirect_function_table:table", "__wasm_call_ctors:function", "heap:memory"]);
}
