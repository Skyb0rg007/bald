//! Element and data segments used by GC and bulk-memory instructions:
//! constant expressions, runtime segment indices, drops and their checks.

use bald_test_support_base::elf_tools::available;
use bald_test_support_wasm_objects::gc_links::{GcLinks, RESULT_THEN_TRAP, each_width, padding_types};
use bald_test_support_wasm_objects::gc_objects::{ARRAY, Body, GcObject, I32, STRUCT, func, reference};
use bald_test_support_wasm_objects::{cat, is_custom, parts, u, validates, write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn result_type() -> Vec<u8> {
    func(&[], &[I32])
}

/// An array type of nullable references to type `index`.
fn ref_array(index: i64) -> Vec<u8> {
    cat(&[b"\x5e", &reference(index, true), b"\x01"])
}

/// A passive element segment of one `ty`-typed `expression`.
fn element(ty: &[u8], expression: &[u8]) -> Vec<u8> {
    cat(&[b"\x05", ty, b"\x01", expression])
}

/// `array.new_elem` of element 0 into array type `array` and `array.get` of
/// its first item.
fn new_elem(array: u32) -> Body<'static> {
    Body::new().op(b"\x41\x00\x41\x01\xfb\x0a").ty(array).data_index(0).op(b"\x41\x00\xfb\x0b").ty(array)
}

/// Removes the sections `drop` selects from the module at `path`.
fn strip(path: &Path, drop: impl Fn(u8, &[u8]) -> bool) {
    let kept: Vec<_> = parts(path).into_iter().filter(|(kind, payload)| !drop(*kind, payload)).collect();
    write(path, &kept);
}

fn section(path: &Path, id: u8) -> Vec<u8> {
    parts(path).into_iter().find(|(kind, _)| *kind == id).unwrap().1
}

fn readobj(path: &Path) -> String {
    let output = Command::new("llvm-readobj").args(["--relocations", "--symbols"]).arg(path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn invalid_array_element_segment_index_is_rejected() {
    each_width(&[], |g| {
        let body = Body::new().op(b"\x41\x00\x41\x00\xfb\x0a").ty(0).op(b"\x00\x1a\x41\x2a").end();
        let obj = g.object(
            "segment",
            GcObject {
                types: vec![ARRAY.to_vec(), result_type()],
                functions: vec![("result", 1, body)],
                ..GcObject::default()
            },
        );
        let error = g.link_error(&[obj], &["--export=result"]);
        assert!(error.contains("invalid runtime element segment index"), "{error}");
    });
}

#[test]
fn array_new_elem_keeps_its_function_alive_through_partial_shared_and_pic_links() {
    each_width(&[], |g| {
        let pad = g.object(
            "padding",
            GcObject { types: padding_types(), elements: vec![b"\x05\x70\x00".to_vec(); 130], ..GcObject::default() },
        );
        let body = new_elem(1).op(b"\xd4\x14").ty(0).end();
        let obj = g.object(
            "element-array",
            GcObject {
                types: vec![result_type(), ref_array(0)],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                elements: vec![element(&reference(0, true), b"\xd2\x00\x0b")],
                ..GcObject::default()
            },
        );
        for inputs in [[pad.clone(), obj.clone()], [obj.clone(), pad.clone()]] {
            for out in g.roundtrips(&inputs, &["--emit-relocs"]) {
                g.check(&out);
            }
        }
        let combined = g.link(&[pad, obj.clone()], &["-r"], "first-elements.o");
        let combined = g.link(&[combined], &["-r"], "second-elements.o");
        let shared_memory = ["--shared-memory", "--max-memory=131072", "--emit-relocs"];
        for out in g.roundtrips(std::slice::from_ref(&combined), &shared_memory) {
            g.check(&out);
        }
        let env = format!("{{env:{{{}}}}}", g.shared_env());
        for out in g.roundtrips(&[combined], &["--shared", "--emit-relocs"]) {
            assert_eq!(g.run(&out, "e.result()", &env), 42, "{}", out.display());
        }
        g.check(&g.link(&[obj], &["--export=result", "--emit-relocs"], "out.wasm"));
    });
}

/// An element constant expression read back through `array.new_elem`:
/// label, types, element segment, body, whether type-section padding
/// precedes it, and extra flags.
type ElementCase = (&'static str, Vec<Vec<u8>>, Vec<u8>, Body<'static>, bool, &'static [&'static str]);

#[test]
fn element_constant_expressions_remap_and_evaluate() {
    each_width(&[], |g| {
        let pad = g.object("padding", GcObject { types: padding_types(), ..GcObject::default() });
        let simd = cat(&[b"\xfd\x0c", &[42], &[0; 15], b"\xfb\x00\x00\x0b"]);
        let cases: Vec<ElementCase> = vec![
            (
                "null-elements",
                vec![STRUCT.to_vec(), ref_array(0), result_type()],
                element(&reference(0, true), b"\xd0\x00\x0b"),
                new_elem(1).op(b"\xd1\x41\x29\x6a").end(),
                true,
                &["--emit-relocs"],
            ),
            (
                "struct-elements",
                vec![STRUCT.to_vec(), ref_array(0), result_type()],
                element(&reference(0, false), b"\x41\x2a\xfb\x00\x00\x0b"),
                new_elem(1).op(b"\xfb\x02").ty(0).op(b"\x00").end(),
                true,
                &["--emit-relocs"],
            ),
            (
                "array-elements",
                vec![ARRAY.to_vec(), ref_array(0), result_type()],
                element(&reference(0, true), b"\x41\x28\x41\x02\x6a\xfb\x08\x00\x01\x0b"),
                new_elem(1).op(b"\x41\x00\xfb\x0b").ty(0).end(),
                true,
                &[],
            ),
            (
                "i31-elements",
                vec![b"\x5e\x6c\x01".to_vec(), result_type()],
                element(b"\x6c", b"\x41\x2a\xfb\x1c\x0b"),
                new_elem(0).op(b"\xfb\x1d").end(),
                false,
                &[],
            ),
            (
                "vector-element",
                vec![b"\x5f\x01\x7b\x00".to_vec(), ref_array(0), result_type()],
                element(&reference(0, true), &simd),
                new_elem(1).op(b"\xfb\x02").ty(0).op(b"\x00\xfd\x1b\x00").end(),
                false,
                &["--extra-features=simd128"],
            ),
            (
                "extern-element",
                vec![b"\x5e\x6e\x01".to_vec(), result_type()],
                element(b"\x6e", b"\x41\x2a\xfb\x1c\xfb\x1b\xfb\x1a\x0b"),
                new_elem(0).op(b"\xfb\x16\x6c\xfb\x1d").end(),
                false,
                &[],
            ),
        ];
        for (label, types, segment, body, padded, flags) in cases {
            let result = types.len() as u32 - 1;
            let obj = g.object(
                label,
                GcObject {
                    types,
                    functions: vec![("result", result, body)],
                    elements: vec![segment],
                    ..GcObject::default()
                },
            );
            let inputs = if padded { vec![pad.clone(), obj] } else { vec![obj] };
            for out in g.roundtrips(&inputs, flags) {
                g.check(&out);
            }
        }
    });
}

#[test]
fn element_global_references_bind_imports_and_definitions() {
    each_width(&[], |g| {
        let body = new_elem(1).op(b"\xfb\x02").ty(0).op(b"\x00").end();
        let obj = g.object(
            "global-element",
            GcObject {
                types: vec![STRUCT.to_vec(), ref_array(0), result_type()],
                functions: vec![("result", 2, body)],
                global_imports: vec![("seed", b"\x7f\x00".to_vec())],
                elements: vec![element(&reference(0, true), b"\x23\x00\xfb\x00\x00\x0b")],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(std::slice::from_ref(&obj), &["--allow-undefined", "--emit-relocs"]) {
            assert_eq!(g.run(&out, "e.result()", "{env:{seed:42}}"), 42, "{}", out.display());
        }
        let provider = g.object(
            "global-provider",
            GcObject { globals: vec![("seed", b"\x7f\x00".to_vec(), b"\x41\x2a\x0b".to_vec())], ..GcObject::default() },
        );
        for out in g.roundtrips(&[obj, provider], &["--emit-relocs"]) {
            g.check(&out);
        }
    });
}

#[test]
fn nested_element_function_references_stay_callable() {
    each_width(&[], |g| {
        let body = new_elem(2).op(b"\xfb\x02").ty(1).op(b"\x00\xd4\x14").ty(0).end();
        let obj = g.object(
            "nested-function",
            GcObject {
                types: vec![result_type(), cat(&[b"\x5f\x01", &reference(0, true), b"\x00"]), ref_array(1)],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                elements: vec![element(&reference(1, true), b"\xd2\x00\xfb\x00\x01\x0b")],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &[]) {
            g.check(&out);
        }
    });
}

/// Operand and result types and constant-expression mutability are full
/// program verification, left to the engine; reference indices remain
/// linker checks.
#[test]
fn element_expression_index_errors_are_rejected_and_type_errors_left_to_validation() {
    each_width(&[], |g| {
        let object = |label: &str, expression: &[u8], global_imports: Vec<(&'static str, Vec<u8>)>| {
            g.object(
                label,
                GcObject {
                    types: vec![STRUCT.to_vec(), result_type()],
                    functions: vec![("result", 1, Body::new().op(b"\x41\x2a").end())],
                    global_imports,
                    elements: vec![element(&reference(0, true), expression)],
                    ..GcObject::default()
                },
            )
        };
        for (expression, message) in [
            (&b"\x41\x01\xfb\x00\x09\x0b"[..], "invalid element type index"),
            (b"\x23\x00\x0b", "invalid element global index"),
            (b"\x10\x00\x0b", "unsupported element constant instruction"),
        ] {
            let error = g.link_error(&[object("bad-expression", expression, vec![])], &["--export=result"]);
            assert!(error.contains(message), "{error}");
        }
        let obj = object("wrong-expression-type", b"\x41\x2a\x0b", vec![]);
        assert!(!validates(&g.link(&[obj], &["--export=result"], "out.wasm")));
        let obj = object("mutable-expression", b"\x23\x00\xfb\x00\x00\x0b", vec![("seed", b"\x7f\x01".to_vec())]);
        // Importing a mutable global needs the mutable-globals feature.
        let flags = ["--export=result", "--allow-undefined", "--extra-features=mutable-globals"];
        assert!(!validates(&g.link(&[obj], &flags, "out.wasm")));
    });
}

/// The legacy passive function-index form is normalized to expressions.
#[test]
fn table_init_from_legacy_passive_elements() {
    each_width(&[], |g| {
        let body = Body::new()
            .op(b"\x41\x00\x41\x00\x41\x01\xfc\x0c")
            .data_index(0)
            .sym(20, "custom")
            .op(b"\x41\x00\x11")
            .ty(0)
            .sym(20, "custom")
            .end();
        let obj = g.object(
            "table-init",
            GcObject {
                types: vec![result_type()],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                tables: vec![("custom", b"\x70\x00\x01".to_vec())],
                elements: vec![b"\x01\x00\x01\x00".to_vec()],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &[]) {
            g.check(&out);
        }
    });
}

#[test]
fn array_init_elem_and_elem_drop_act_on_their_own_segments() {
    each_width(&[], |g| {
        let body = Body::with_locals(b"\x01\x01\x63")
            .ty(1)
            .op(b"\xfc\x0d")
            .data_index(0)
            .op(b"\x41\x01\xfb\x07")
            .ty(1)
            .op(b"\x22\x00\x41\x00\x41\x00\x41\x01\xfb\x13")
            .ty(1)
            .data_index(1)
            .op(b"\xfc\x0d")
            .data_index(1)
            .op(b"\x20\x00\x41\x00\xfb\x0b")
            .ty(1)
            .op(b"\xd4\x14")
            .ty(0)
            .end();
        let segment = element(&reference(0, true), b"\xd2\x00\x0b");
        let obj = g.object(
            "init-elements",
            GcObject {
                types: vec![result_type(), ref_array(0)],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                elements: vec![segment.clone(), segment],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &[]) {
            assert_eq!(g.run(&out, RESULT_THEN_TRAP, "{}"), 42, "{}", out.display());
        }
    });
}

#[test]
fn runtime_element_indices_are_valid_nonoverlapping_and_passive() {
    each_width(&[], |g| {
        let object = |label: &str, body: Body<'static>, segment: &[u8]| {
            g.object(
                label,
                GcObject {
                    types: vec![result_type()],
                    functions: vec![("result", 0, body)],
                    elements: vec![segment.to_vec()],
                    ..GcObject::default()
                },
            )
        };
        let cases = [
            ("bad-element", Body::new().op(b"\xfc\x0d\x01\x41\x2a"), &b"\x05\x70\x00"[..], "invalid runtime element"),
            (
                "bad-element",
                Body::new().op(b"\xfc\x0d\x81\x80\x80\x80\x00\x41\x2a"),
                b"\x05\x70\x00",
                "invalid runtime element",
            ),
            (
                "overlap-element",
                Body::new().op(b"\xfc\x0d").ty(0).op(b"\x41\x2a"),
                b"\x05\x70\x00",
                "overlaps a relocation",
            ),
            (
                "declarative-element",
                Body::new().op(b"\xfc\x0d").data_index(0).op(b"\x41\x2a"),
                b"\x03\x00\x00",
                "require passive element",
            ),
        ];
        for (label, body, segment, message) in cases {
            let error = g.link_error(&[object(label, body.end(), segment)], &["--export=result"]);
            assert!(error.contains(message), "{label}: {error}");
        }
    });
}

#[test]
fn array_new_data_keeps_segment_identity_among_active_and_padding_segments() {
    each_width(&[], |g| {
        let pad = g
            .object("padding", GcObject { types: padding_types(), data: vec![vec![0; 4]; 130], ..GcObject::default() });
        let body = Body::new().op(b"\x41\x00\x41\x01\xfb\x09").ty(0).data_index(0).op(b"\x41\x00\xfb\x0b").ty(0).end();
        let obj = g.object(
            "data-array",
            GcObject {
                types: vec![ARRAY.to_vec(), result_type()],
                functions: vec![("result", 1, body)],
                data: vec![b"\x2a\0\0\0".to_vec()],
                active_data: vec![vec![0xff; 4], vec![0; 4]],
                ..GcObject::default()
            },
        );
        for inputs in [[pad.clone(), obj.clone()], [obj.clone(), pad.clone()]] {
            for out in g.roundtrips(&inputs, &[]) {
                g.check(&out);
            }
        }
        for out in g.roundtrips(&[pad.clone(), obj.clone()], &["--shared-memory", "--max-memory=131072"]) {
            g.check(&out);
        }
        let env = format!("{{env:{{{}}}}}", g.shared_env());
        for out in g.roundtrips(&[pad, obj.clone()], &["--shared"]) {
            assert_eq!(g.run(&out, "e.result()", &env), 42, "{}", out.display());
        }
        g.check(&g.link(&[obj], &["--export=result", "--emit-relocs"], "out.wasm"));
    });
}

/// `memory.init` of passive segment 0 at address 0, then a load of it.
fn memory_init(g: &GcLinks, drop: bool) -> Body<'static> {
    let pointer = g.pointer();
    let body = Body::new().op(&cat(&[&pointer, b"\x41\x00\x41\x04\xfc\x08"])).data_index(0).op(b"\x00");
    let body = if drop { body.op(b"\xfc\x09").data_index(0) } else { body };
    body.op(&cat(&[&pointer, b"\x28\x02\x00"])).end()
}

#[test]
fn passive_data_feeds_memory_init() {
    each_width(&[], |g| {
        let obj = g.object(
            "memory-init",
            GcObject {
                types: vec![result_type()],
                functions: vec![("result", 0, memory_init(g, false))],
                data: vec![b"\x2a\0\0\0".to_vec()],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &[]) {
            g.check(&out);
        }
    });
}

fn strip_features(path: &Path) {
    strip(path, |kind, payload| is_custom(kind, payload, "target_features"));
}

#[test]
fn core_passive_data_links_with_or_without_feature_metadata() {
    each_width(&[], |g| {
        let pad = g.object("padding", GcObject { data: vec![vec![0; 4]; 130], modern: false, ..GcObject::default() });
        let obj = g.object(
            "core-data",
            GcObject {
                types: vec![result_type()],
                functions: vec![("result", 0, memory_init(g, true))],
                data: vec![b"\x2a\0\0\0".to_vec()],
                modern: false,
                ..GcObject::default()
            },
        );
        for features in [true, false] {
            if !features {
                strip_features(&pad);
                strip_features(&obj);
            }
            for out in g.roundtrips(&[pad.clone(), obj.clone()], &[]) {
                assert_eq!(g.run(&out, RESULT_THEN_TRAP, "{}"), 42, "features {features}: {}", out.display());
            }
        }
        let bad = g.object(
            "bad-core-data",
            GcObject {
                types: vec![func(&[], &[])],
                functions: vec![("bad", 0, Body::new().op(b"\xfc\x09\x01").end())],
                data: vec![b"x".to_vec()],
                modern: false,
                ..GcObject::default()
            },
        );
        for flags in [&[][..], &["-r"]] {
            let error = g.link_error(std::slice::from_ref(&bad), flags);
            assert!(error.contains("invalid runtime data segment index"), "{flags:?}: {error}");
        }
        strip(&obj, |kind, _| kind == 12);
        for flags in [&[][..], &["-r"]] {
            let error = g.link_error(std::slice::from_ref(&obj), flags);
            assert!(error.contains("require a data count section"), "{flags:?}: {error}");
        }
    });
}

/// The `Segment:` indices of the data symbols obj2yaml lists for `path`.
fn yaml_segments(path: &Path) -> Vec<u32> {
    let output = Command::new("obj2yaml").arg(path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let yaml = String::from_utf8_lossy(&output.stdout);
    let segments: Vec<u32> = yaml
        .lines()
        .filter(|line| line.starts_with(char::is_whitespace))
        .filter_map(|line| line.trim_start().strip_prefix("Segment:"))
        .map(|index| index.trim().parse().unwrap())
        .collect();
    assert!(!segments.is_empty(), "{yaml}");
    segments
}

/// Addressable C data next to 131 application-owned passive segments, with
/// `--emit-relocs`: LLVM independently checks metadata counts and relocation
/// coordinates, including DATA relocations after passive data.
#[test]
fn retained_runtime_data_metadata_stays_readable_by_llvm() {
    each_width(&["clang", "llvm-readobj", "obj2yaml"], |g| {
        let source = g.path("addressable.c");
        std::fs::write(&source, "int value=21; int *ptr=&value; int result(void){return *ptr*2;}\n").unwrap();
        let addressable = g.path("addressable.o");
        let target = if g.wide { "--target=wasm64-unknown-unknown" } else { "--target=wasm32-unknown-unknown" };
        let output = Command::new("clang")
            .args([target, "-O1", "-fPIC", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&addressable)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let pad =
            g.object("padding", GcObject { data: vec![b"zero".to_vec(); 130], modern: false, ..GcObject::default() });
        let literal = g.object(
            "literal",
            GcObject {
                types: vec![result_type()],
                functions: vec![("literal", 0, memory_init(g, false))],
                data: vec![b"\x2a\0\0\0".to_vec()],
                modern: false,
                ..GcObject::default()
            },
        );
        let env = format!("{{env:{{{}}}}}", g.shared_env());
        for partial in [false, true] {
            let mut inputs = vec![pad.clone(), literal.clone(), addressable.clone()];
            if partial {
                inputs = vec![g.link(&inputs, &["-r"], "retained-data.o")];
            }
            for pic in [false, true] {
                for compressed in [false, true] {
                    let mut flags = vec!["--export=result", "--export=literal", "--emit-relocs"];
                    if pic {
                        flags.push("--pie");
                    }
                    if compressed {
                        flags.extend(["--compress-relocations", "--strip-all"]);
                    }
                    let out = g.link(&inputs, &flags, "out.wasm");
                    let sum = g.run(&out, "(e.__wasm_apply_data_relocs?.(),e.result()+e.literal())", &env);
                    assert_eq!(sum, 84, "{flags:?}");
                    assert!(readobj(&out).contains("R_WASM_MEMORY_ADDR"), "{flags:?}");
                    let segments = yaml_segments(&out);
                    assert!(segments.iter().all(|&index| index >= 131), "{flags:?}: {segments:?}");
                }
            }
        }
        for flags in [&[][..], &["--pie"]] {
            let base = ["--export=literal", "--emit-relocs", "--initial-memory=131072"];
            let out = g.link(std::slice::from_ref(&literal), &[&base[..], flags].concat(), "out.wasm");
            assert_eq!(g.run(&out, "e.literal()", &env), 42, "{flags:?}");
            readobj(&out);
        }
    });
}

/// `table.init` and `elem.drop` on core passive elements, with and without
/// feature metadata (a memory64 object without it has no memory width, so
/// that variant is wasm32-only). Compact function-list encoding saves the
/// `ref.func`/`end` bytes, while `hidden`'s index shifts past exported
/// padding.
#[test]
fn core_passive_elements_compact_and_relocate_with_or_without_feature_metadata() {
    if !available("llvm-readobj") {
        eprintln!("skipping: llvm-readobj not available");
        return;
    }
    each_width(&[], |g| {
        let pad_body = Body::new().op(b"\xfc\x0d").data_index(0).end();
        let pad = g.object(
            "padding",
            GcObject {
                types: vec![func(&[], &[])],
                functions: vec![("padding", 0, pad_body)],
                elements: vec![b"\x01\x00\x00".to_vec(); 130],
                modern: false,
                ..GcObject::default()
            },
        );
        // Leave room after the last operand for LLVM's conservative five-byte
        // relocation bounds check, even when the operand itself is compressed.
        let body = Body::new()
            .op(b"\x41\x00\x41\x00\x41\x01\xfc\x0c")
            .data_index(0)
            .sym(20, "dispatch")
            .op(b"\xfc\x0d")
            .data_index(0)
            .op(b"\x41\x00\x11")
            .ty(0)
            .sym(20, "dispatch")
            .op(&[1; 4])
            .end();
        let obj = g.object(
            "core-elements",
            GcObject {
                types: vec![result_type()],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                tables: vec![("dispatch", b"\x70\x00\x01".to_vec())],
                elements: vec![b"\x01\x00\x01\x00".to_vec()],
                modern: false,
                ..GcObject::default()
            },
        );
        let expected = cat(&[&u(131), &b"\x01\x00\x00".repeat(130), b"\x01\x00\x01\x01"]);
        let variants: &[bool] = if g.wide { &[true] } else { &[true, false] };
        for &features in variants {
            if !features {
                strip_features(&pad);
                strip_features(&obj);
            }
            for retained in [false, true] {
                let flags: &[&str] =
                    if retained { &["--export=padding", "--emit-relocs"] } else { &["--export=padding"] };
                for out in g.roundtrips(&[pad.clone(), obj.clone()], flags) {
                    assert_eq!(g.run(&out, RESULT_THEN_TRAP, "{}"), 42, "{}", out.display());
                    assert_eq!(section(&out, 9), expected, "{}", out.display());
                    if retained {
                        let dump = readobj(&out);
                        for wanted in ["Name: hidden", "R_WASM_TABLE_NUMBER_LEB", "R_WASM_TYPE_INDEX_LEB"] {
                            assert!(dump.contains(wanted), "{wanted}: {dump}");
                        }
                    }
                }
            }
        }
        let bad = g.object(
            "bad-core-element",
            GcObject {
                types: vec![func(&[], &[])],
                functions: vec![("bad", 0, Body::new().op(b"\xfc\x0d\x01").end())],
                elements: vec![b"\x01\x00\x00".to_vec()],
                modern: false,
                ..GcObject::default()
            },
        );
        for flags in [&[][..], &["-r"]] {
            let error = g.link_error(std::slice::from_ref(&bad), flags);
            assert!(error.contains("invalid runtime element segment index"), "{flags:?}: {error}");
        }
    });
}

/// Keeps an array in a typed local, initializes it from bytes, then drops
/// the segment: a second invocation must trap, even after partial linking.
#[test]
fn array_init_data_then_data_drop_traps_the_next_call() {
    each_width(&[], |g| {
        let body = Body::with_locals(b"\x01\x01\x63")
            .ty(0)
            .op(b"\xfc\x09")
            .data_index(0)
            .op(b"\x41\x01\xfb\x07")
            .ty(0)
            .op(b"\x22\x00\x41\x00\x41\x00\x41\x01\xfb\x12")
            .ty(0)
            .data_index(1)
            .op(b"\xfc\x09")
            .data_index(1)
            .op(b"\x20\x00\x41\x00\xfb\x0b")
            .ty(0)
            .end();
        let obj = g.object(
            "init-data",
            GcObject {
                types: vec![ARRAY.to_vec(), result_type()],
                functions: vec![("result", 1, body)],
                data: vec![b"\x2a\0\0\0".to_vec(); 2],
                ..GcObject::default()
            },
        );
        for out in g.roundtrips(&[obj], &[]) {
            assert_eq!(g.run(&out, RESULT_THEN_TRAP, "{}"), 42, "{}", out.display());
        }
    });
}

#[test]
fn runtime_data_indices_are_valid_nonoverlapping_and_passive() {
    each_width(&[], |g| {
        let new_data = || Body::new().op(b"\x41\x00\x41\x01\xfb\x09").ty(0);
        let object = |label: &str, body: Body<'static>, data: Vec<Vec<u8>>, active_data: Vec<Vec<u8>>| -> PathBuf {
            g.object(
                label,
                GcObject {
                    types: vec![ARRAY.to_vec(), result_type()],
                    functions: vec![("result", 1, body.op(b"\x1a\x41\x2a").end())],
                    data,
                    active_data,
                    ..GcObject::default()
                },
            )
        };
        let zero = || vec![vec![0; 4]];
        let cases = [
            ("bad-data", new_data().op(b"\x01"), zero(), vec![], "invalid runtime data"),
            ("bad-data", new_data().op(b"\x81\x80\x80\x80\x00"), zero(), vec![], "invalid runtime data"),
            ("active-data", new_data().data_index(0), vec![], zero(), "require passive data"),
            ("overlap-data", new_data().ty(0), zero(), vec![], "overlaps a relocation"),
        ];
        for (label, body, data, active_data, message) in cases {
            let error = g.link_error(&[object(label, body, data, active_data)], &["--export=result"]);
            assert!(error.contains(message), "{label}: {error}");
        }
    });
}
