//! GC and typed-reference objects: type-index remapping, recursive type
//! identity and typed interfaces across objects, archives, wrappers and
//! shared libraries. LLVM's object reader does not yet accept GC types, so
//! results come from running the output under Node, not from LLD parity.

use bald_test_support_wasm_objects::gc_links::{GcLinks, archive_bytes, each_width, instance_export, padding_types};
use bald_test_support_wasm_objects::gc_objects::{ARRAY, Body, GcObject, I32, STRUCT, func, reference};
use bald_test_support_wasm_objects::{cat, traps};

fn padding(g: &GcLinks) -> std::path::PathBuf {
    g.object("padding", GcObject { types: padding_types(), ..GcObject::default() })
}

fn result_type() -> Vec<u8> {
    func(&[], &[I32])
}

/// `make`, returning a new `STRUCT` (type 0) holding 42.
fn make_struct(g: &GcLinks, label: &str) -> std::path::PathBuf {
    let make = Body::new().op(b"\x41\x2a\xfb\x00").ty(0).end();
    g.object(
        label,
        GcObject {
            types: vec![STRUCT.to_vec(), func(&[], &[&reference(0, false)])],
            functions: vec![("make", 1, make)],
            ..GcObject::default()
        },
    )
}

#[test]
fn struct_and_array_type_indices_follow_shifted_type_sections() {
    each_width(&[], |g| {
        let pad = padding(g);
        let body = Body::new().op(b"\x41\x2a\xfb\x00").ty(0).op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let types = vec![STRUCT.to_vec(), result_type()];
        let obj = g.object("struct", GcObject { types, functions: vec![("result", 1, body)], ..GcObject::default() });
        for out in g.roundtrips(&[pad.clone(), obj], &[]) {
            g.check(&out);
        }
        let body = Body::new().op(b"\x41\x2a\x41\x03\xfb\x06").ty(0).op(b"\x41\x01\xfb\x0b").ty(0).end();
        let types = vec![ARRAY.to_vec(), result_type()];
        let obj = g.object("array", GcObject { types, functions: vec![("result", 1, body)], ..GcObject::default() });
        for out in g.roundtrips(&[pad, obj], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn recursive_type_groups_unify_across_objects() {
    each_width(&[], |g| {
        let group_a = cat(&[b"\x4e\x02\x5f\x01", &reference(1, true), b"\x00\x5f\x01", &reference(0, true), b"\x00"]);
        let group_b = cat(&[b"\x4e\x02\x5f\x01", &reference(2, true), b"\x00\x5f\x01", &reference(1, true), b"\x00"]);
        let make = Body::new().op(b"\xd0").ty(1).op(b"\xfb\x00").ty(0).end();
        let a = g.object(
            "provider",
            GcObject {
                types: vec![group_a, func(&[], &[&reference(0, false)])],
                functions: vec![("make", 2, make)],
                ..GcObject::default()
            },
        );
        let read = Body::new().op(b"\x10").sym(0, "make").op(b"\xfb\x02").ty(1).op(b"\x00\xd1\x41\x29\x6a").end();
        let b = g.object(
            "consumer",
            GcObject {
                types: vec![func(&[I32], &[]), group_b, func(&[], &[&reference(1, false)]), result_type()],
                functions: vec![("result", 4, read)],
                imports: vec![("make", 3)],
                ..GcObject::default()
            },
        );
        for objects in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            for out in g.roundtrips(&objects, &[]) {
                g.check(&out);
            }
        }
    });
}

#[test]
fn unordered_type_relocations_keep_lookup_and_missing_checks() {
    each_width(&[], |g| {
        let mut body = Body::new();
        for _ in 0..64 {
            body = body.op(b"\x41\x2a\xfb\x00").ty(0).op(b"\xfb\x02").ty(0).op(b"\x00\x1a");
        }
        let mut body = body.op(b"\x41\x2a").end();
        let types = || vec![STRUCT.to_vec(), result_type()];
        let spec = |body: Body<'static>| GcObject {
            types: types(),
            functions: vec![("result", 1, body)],
            ..GcObject::default()
        };
        let ordered = g.object("ordered-types", spec(body.clone()));
        body.relocs.reverse();
        let unordered = g.object("unordered-types", spec(body.clone()));
        let expected = std::fs::read(g.link(std::slice::from_ref(&ordered), &["--export=result"], "out.wasm")).unwrap();
        assert!(
            std::fs::read(g.link(std::slice::from_ref(&unordered), &["--export=result"], "out.wasm")).unwrap()
                == expected
        );
        for obj in [ordered, unordered] {
            for out in g.roundtrips(&[obj], &["--emit-relocs"]) {
                g.check(&out);
            }
        }
        body.relocs.pop();
        let missing = g.object("missing-unordered-type", spec(body));
        for flags in [&[][..], &["-r"]] {
            let error = g.preserved_error(std::slice::from_ref(&missing), flags, "out.wasm");
            assert!(error.contains("requires a padded R_WASM_TYPE_INDEX_LEB"), "{flags:?}: {error}");
        }
    });
}

#[test]
fn typed_locals_and_call_ref_follow_shifted_types() {
    each_width(&[], |g| {
        let pad = padding(g);
        let callee = Body::new().op(b"\x41\x2a").end();
        let body = Body::with_locals(b"\x01\x01\x63")
            .ty(0)
            .op(b"\xd2")
            .sym(0, "callee")
            .op(b"\x21\x00\x20\x00\x14")
            .ty(0)
            .end();
        let obj = g.object(
            "typed-call",
            GcObject {
                types: vec![result_type()],
                functions: vec![("callee", 0, callee), ("result", 0, body)],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[pad, obj], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn typed_globals_hold_constant_structs() {
    each_width(&[], |g| {
        let pad = g.object("padding", GcObject { types: vec![func(&[I32], &[])], ..GcObject::default() });
        let body = Body::new().op(b"\x23").sym(7, "value").op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let obj = g.object(
            "global",
            GcObject {
                types: vec![STRUCT.to_vec(), result_type()],
                functions: vec![("result", 1, body)],
                globals: vec![("value", cat(&[&reference(0, false), b"\x00"]), b"\x41\x2a\xfb\x00\x00\x0b".to_vec())],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[pad, obj], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn subtype_casts_and_typed_tables_keep_their_types() {
    each_width(&[], |g| {
        let parent = cat(&[b"\x50\x00", STRUCT]);
        let child = cat(&[b"\x4f\x01\x00", STRUCT]);
        let body =
            Body::new().op(b"\x41\x2a\xfb\x00").ty(1).op(b"\xfb\x16").ty(0).op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let obj = g.object(
            "subtype",
            GcObject {
                types: vec![parent, child, result_type()],
                functions: vec![("result", 2, body)],
                tables: vec![("refs", cat(&[&reference(0, true), b"\x00\x01"]))],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &["--export=refs"]) {
            g.check(&out);
            assert_eq!(g.run(&out, "e.refs.length", "{}"), 1);
        }
    });
}

#[test]
fn incompatible_struct_signatures_mismatch_despite_equal_raw_indices() {
    each_width(&[], |g| {
        let a = make_struct(g, "a");
        let body = Body::new().op(b"\x10").sym(0, "make").op(b"\x1a\x41\x2a").end();
        let b = g.object(
            "b",
            GcObject {
                types: vec![ARRAY.to_vec(), func(&[], &[&reference(0, false)]), result_type()],
                functions: vec![("result", 2, body)],
                imports: vec![("make", 1)],
                ..GcObject::default()
            },
        );
        for mode in ["-r", "--export=result"] {
            let error = g.link_error(&[a.clone(), b.clone()], &["--fatal-warnings", mode]);
            assert!(error.contains("signature mismatch"), "{mode}: {error}");
        }
    });
}

#[test]
fn unrelocated_type_index_is_rejected_and_output_preserved() {
    each_width(&[], |g| {
        let obj = g.object(
            "bad",
            GcObject {
                types: vec![STRUCT.to_vec(), result_type()],
                functions: vec![("result", 1, Body::new().op(b"\xfb\x01\x00\x1a\x41\x2a").end())],
                ..GcObject::default()
            },
        );
        for flags in [&[][..], &["-r"]] {
            let error = g.preserved_error(std::slice::from_ref(&obj), flags, "out.wasm");
            assert!(error.contains("requires a padded R_WASM_TYPE_INDEX_LEB"), "{flags:?}: {error}");
        }
    });
}

#[test]
fn reference_outside_recursion_group_and_nonfunction_signature_are_rejected() {
    each_width(&[], |g| {
        let cases = [
            (cat(&[b"\x5f\x01", &reference(1, true), b"\x00"]), "outside its recursion group"),
            (STRUCT.to_vec(), "non-function type"),
        ];
        for (ty, message) in cases {
            let obj = g.object(
                "bad",
                GcObject {
                    types: vec![ty],
                    functions: vec![("result", 0, Body::new().op(b"\x41\x2a").end())],
                    ..GcObject::default()
                },
            );
            let error = g.link_error(&[obj], &["--export=result"]);
            assert!(error.contains(message), "{error}");
        }
    });
}

#[test]
fn typed_global_imports_resolve_across_objects_and_modules() {
    each_width(&[], |g| {
        let a = g.object(
            "provider",
            GcObject {
                types: vec![STRUCT.to_vec()],
                globals: vec![("value", cat(&[&reference(0, false), b"\x00"]), b"\x41\x2a\xfb\x00\x00\x0b".to_vec())],
                ..GcObject::default()
            },
        );
        let body = Body::new().op(b"\x23").sym(7, "value").op(b"\xfb\x02").ty(1).op(b"\x00").end();
        let b = g.object(
            "consumer",
            GcObject {
                types: vec![func(&[I32], &[]), STRUCT.to_vec(), result_type()],
                functions: vec![("result", 2, body)],
                global_imports: vec![("value", cat(&[&reference(1, false), b"\x00"]))],
                ..GcObject::default()
            },
        );
        for objects in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            for out in g.roundtrips(&objects, &[]) {
                g.check(&out);
            }
        }
        let provider = g.link(&[a], &["--export=value"], "provider.wasm");
        let consumer = g.link(&[b], &["--export=result", "--allow-undefined"], "out.wasm");
        let imports = format!("{{env:{{value:{}}}}}", instance_export(&provider, "value"));
        assert_eq!(g.run(&consumer, "e.result()", &imports), 42);
    });
}

#[test]
fn constructor_wrappers_keep_typed_parameters_and_results() {
    each_width(&[], |g| {
        let make = Body::new().op(b"\x41\x2a\xfb\x00").ty(0).end();
        let read = Body::new().op(b"\x20\x00\xfb\x02").ty(0).op(b"\x00").end();
        let obj = g.object(
            "constructors",
            GcObject {
                types: vec![
                    STRUCT.to_vec(),
                    func(&[], &[&reference(0, false)]),
                    func(&[&reference(0, true)], &[I32]),
                    cat(&[b"\x50\x00", &func(&[], &[])]),
                ],
                functions: vec![("make", 1, make), ("read", 2, read), ("init", 3, Body::new().end())],
                constructors: vec!["init"],
                ..GcObject::default()
            },
        );
        for partial in [false, true] {
            let inputs =
                if partial { vec![g.link(std::slice::from_ref(&obj), &["-r"], "ctors.o")] } else { vec![obj.clone()] };
            let out = g.link(&inputs, &["--export=make", "--export=read"], "out.wasm");
            assert_eq!(g.run(&out, "e.read(e.make())", "{}"), 42, "partial {partial}");
        }
    });
}

#[test]
fn missing_wrap_import_copies_recursive_type_dependencies() {
    each_width(&[], |g| {
        let a = make_struct(g, "make");
        let body = Body::new().op(b"\x10").sym(0, "make").op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let b = g.object(
            "use",
            GcObject {
                types: vec![STRUCT.to_vec(), func(&[], &[&reference(0, false)]), result_type()],
                functions: vec![("result", 2, body)],
                imports: vec![("make", 1)],
                ..GcObject::default()
            },
        );
        let provider = g.link(std::slice::from_ref(&a), &["--export=make"], "provider.wasm");
        let imports = format!("{{env:{{__wrap_make:{}}}}}", instance_export(&provider, "make"));
        for partial in [false, true] {
            let (inputs, options): (Vec<_>, &[&str]) = if partial {
                (vec![g.link(&[a.clone(), b.clone()], &["-r", "--wrap=make"], "wrapped.o")], &[])
            } else {
                (vec![a.clone(), b.clone()], &["--wrap=make"])
            };
            let out = g.link(&inputs, &[&["--export=result", "--allow-undefined"], options].concat(), "out.wasm");
            assert_eq!(g.run(&out, "e.result()", &imports), 42, "partial {partial}");
        }
    });
}

#[test]
fn typed_shared_library_interfaces_link_and_run() {
    each_width(&[], |g| {
        let a = make_struct(g, "provider");
        let body = Body::new().op(b"\x10").sym(0, "make").op(b"\xfb\x02").ty(1).op(b"\x00").end();
        let b = g.object(
            "consumer",
            GcObject {
                types: vec![func(&[I32], &[]), STRUCT.to_vec(), func(&[], &[&reference(1, false)]), result_type()],
                functions: vec![("result", 3, body)],
                imports: vec![("make", 2)],
                ..GcObject::default()
            },
        );
        for partial in [false, true] {
            let provider_inputs =
                if partial { vec![g.link(std::slice::from_ref(&a), &["-r"], "provider.o")] } else { vec![a.clone()] };
            let provider = g.link(&provider_inputs, &["--shared"], "provider.so");
            let mut inputs =
                if partial { vec![g.link(std::slice::from_ref(&b), &["-r"], "consumer.o")] } else { vec![b.clone()] };
            inputs.push(provider.clone());
            let consumer = g.link(&inputs, &["--shared", "--export=result"], "out.wasm");
            let imports = format!(
                "(()=>{{const env={{{},__indirect_function_table:new WebAssembly.Table({{initial:8,element:'anyfunc'}})}};\
                 const a=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync({:?})),{{env}});\
                 return {{env:{{...env,make:a.exports.make}}}};}})()",
                g.shared_env(),
                provider.display().to_string()
            );
            assert_eq!(g.run(&consumer, "e.result()", &imports), 42, "partial {partial}");
        }
    });
}

#[test]
fn archive_members_with_gc_types_are_extracted() {
    each_width(&[], |g| {
        let a = make_struct(g, "member");
        let body = Body::new().op(b"\x10").sym(0, "make").op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let b = g.object(
            "consumer",
            GcObject {
                types: vec![STRUCT.to_vec(), func(&[], &[&reference(0, false)]), result_type()],
                functions: vec![("result", 2, body)],
                imports: vec![("make", 1)],
                ..GcObject::default()
            },
        );
        let archive = g.path("libgc.a");
        std::fs::write(&archive, archive_bytes(&std::fs::read(&a).unwrap())).unwrap();
        for out in g.roundtrips(&[b, archive], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn typed_block_select_and_ref_null_types_survive_compression() {
    each_width(&[], |g| {
        let pad = padding(g);
        let body = Body::new()
            .op(b"\x02\x63")
            .ty(0)
            .op(b"\xd0")
            .ty(0)
            .op(b"\xd0")
            .ty(0)
            .op(b"\x41\x01\x1c\x01\x63")
            .ty(0)
            .op(b"\x0b\xd1\x41\x29\x6a")
            .end();
        let types = vec![STRUCT.to_vec(), result_type()];
        let obj =
            g.object("typed-block", GcObject { types, functions: vec![("result", 1, body)], ..GcObject::default() });
        for out in g.roundtrips(&[pad, obj], &["--emit-relocs"]) {
            g.check(&out);
        }
    });
}

#[test]
fn address_only_import_normalization_copies_type_dependencies() {
    each_width(&[], |g| {
        let address = Body::new().op(b"\x41").sym(1, "host").end();
        let a = g.object(
            "address",
            GcObject {
                types: vec![STRUCT.to_vec(), func(&[], &[&reference(0, false)]), result_type()],
                functions: vec![("address", 2, address)],
                imports: vec![("host", 1)],
                ..GcObject::default()
            },
        );
        let read = Body::new().op(b"\x10").sym(0, "host").op(b"\x41\x00\xfb\x0b").ty(1).end();
        let b = g.object(
            "caller",
            GcObject {
                types: vec![func(&[I32], &[]), ARRAY.to_vec(), func(&[], &[&reference(1, false)]), result_type()],
                functions: vec![("result", 3, read)],
                imports: vec![("host", 2)],
                ..GcObject::default()
            },
        );
        let make = Body::new().op(b"\x41\x2a\x41\x01\xfb\x06").ty(0).end();
        let provider = g.object(
            "provider",
            GcObject {
                types: vec![ARRAY.to_vec(), func(&[], &[&reference(0, false)])],
                functions: vec![("host", 1, make)],
                ..GcObject::default()
            },
        );
        let provider = g.link(&[provider], &["--export=host"], "provider.wasm");
        let imports = format!("{{env:{{host:{}}}}}", instance_export(&provider, "host"));
        for out in g.roundtrips(&[a, b], &["--export=address", "--allow-undefined"]) {
            assert_eq!(g.run(&out, "e.result()", &imports), 42, "{}", out.display());
        }
    });
}

#[test]
fn branch_casts_remap_both_heap_types() {
    each_width(&[], |g| {
        let pad = padding(g);
        let body = Body::new()
            .op(b"\x02\x63")
            .ty(0)
            .op(b"\xd0")
            .ty(0)
            .op(b"\xfb\x18\x03\x00\x6e")
            .ty(0)
            .op(b"\x00\x0b\xd1\x41\x29\x6a")
            .end();
        let types = vec![STRUCT.to_vec(), result_type()];
        let obj =
            g.object("branch-cast", GcObject { types, functions: vec![("result", 1, body)], ..GcObject::default() });
        for out in g.roundtrips(&[pad, obj], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn array_copy_remaps_both_type_operands() {
    each_width(&[], |g| {
        let pad = padding(g);
        let body = Body::with_locals(b"\x01\x02\x63")
            .ty(0)
            .op(b"\x41\x2a\x41\x01\xfb\x06")
            .ty(0)
            .op(b"\x21\x00")
            .op(b"\x41\x00\x41\x01\xfb\x06")
            .ty(0)
            .op(b"\x21\x01")
            .op(b"\x20\x01\x41\x00\x20\x00\x41\x00\x41\x01\xfb\x11")
            .ty(0)
            .ty(0)
            .op(b"\x20\x01\x41\x00\xfb\x0b")
            .ty(0)
            .end();
        let types = vec![ARRAY.to_vec(), result_type()];
        let obj =
            g.object("array-copy", GcObject { types, functions: vec![("result", 1, body)], ..GcObject::default() });
        for out in g.roundtrips(&[pad, obj], &[]) {
            g.check(&out);
        }
    });
}

/// A typed function reference from an element segment survives `--wrap`
/// of an import, archive extraction of the wrapper, and a signature mismatch
/// that turns the call into a trap.
#[test]
fn passive_element_imports_follow_wrapping_archives_and_mismatches() {
    each_width(&[], |g| {
        let body = Body::new()
            .op(b"\x41\x00\x41\x01\xfb\x0a")
            .ty(1)
            .data_index(0)
            .op(b"\x41\x00\xfb\x0b")
            .ty(1)
            .op(b"\xd4\x14")
            .ty(0)
            .end();
        let obj = g.object(
            "element-import",
            GcObject {
                types: vec![result_type(), cat(&[b"\x5e", &reference(0, true), b"\x01"])],
                functions: vec![("result", 0, body)],
                imports: vec![("hidden", 0)],
                elements: vec![cat(&[b"\x05", &reference(0, true), b"\x01\xd2\x00\x0b"])],
                ..GcObject::default()
            },
        );
        let provider = g.object(
            "provider",
            GcObject {
                types: vec![result_type()],
                functions: vec![
                    ("hidden", 0, Body::new().op(b"\x41\x01").end()),
                    ("__wrap_hidden", 0, Body::new().op(b"\x41\x2a").end()),
                ],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj.clone(), provider.clone()], &["--wrap=hidden"]) {
            g.check(&out);
        }
        let archive = g.path("libelements.a");
        std::fs::write(&archive, archive_bytes(&std::fs::read(&provider).unwrap())).unwrap();
        for out in g.roundtrips(&[obj.clone(), archive], &["--wrap=hidden"]) {
            g.check(&out);
        }
        let mismatch = g.object(
            "mismatch",
            GcObject {
                types: vec![func(&[I32], &[I32])],
                functions: vec![("hidden", 0, Body::new().op(b"\x20\x00").end())],
                ..GcObject::default()
            },
        );
        let error = g.link_error(&[obj.clone(), mismatch.clone()], &["--export=result", "--fatal-warnings"]);
        assert!(error.contains("function signature mismatch"), "{error}");
        let out = g.link(&[obj, mismatch], &["--export=result"], "out.wasm");
        assert!(traps(&out, "e.result()", "{}"));
    });
}
