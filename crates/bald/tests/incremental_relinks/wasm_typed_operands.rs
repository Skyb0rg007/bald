//! Repeated localized updates of Wasm type and runtime-segment operands,
//! checked against a scratch link and by running the output under Node.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_wasm_objects::execute;
use bald_test_support_wasm_objects::gc_objects::{
    ARRAY, Body, GcObject, I32, STRUCT, Target, func, gc_object, reference, signed,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Output;

const PLAIN_AND_PARTIAL: [&[&str]; 2] = [&[], &["-r"]];
const FINAL_EMITTED_AND_PARTIAL: [&[&str]; 3] = [&[], &["--emit-relocs"], &["-r"]];

fn scratch() -> Option<tempfile::TempDir> {
    if !available("node") {
        eprintln!("skipping: node not available");
        return None;
    }
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    Some(temp)
}

fn run(flags: &[&str], objects: &[PathBuf], output: &Path, cache: &OsStr) -> Output {
    std::process::Command::new(bald_executable())
        .args(["-flavor", "wasm"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(output)
        .env("BALD_CACHE", cache)
        .env("DEBUGINFOD_URLS", "")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Links `objects` with bald's cache, which must (or must not) patch, then
/// without it: the outputs must match and (linked on, if partial) return
/// `expected`.
fn check_link(dir: &Path, objects: &[PathBuf], expected: i64, patch: bool, extra: &[&str], mode: &[&str]) {
    let flags = [&["--threads=1", "--stats", "--incremental", "--no-entry", "--export=result"], extra, mode].concat();
    let link = |output: &Path, cache: &OsStr| {
        let result = run(&flags, objects, output, cache);
        assert!(result.status.success(), "{flags:?}: {}", stderr(&result));
        stderr(&result)
    };
    let output = dir.join("out.wasm");
    let log = link(&output, dir.join("cache").as_os_str());
    assert_eq!(log.contains("patch-link:"), patch, "{flags:?}: {log}");
    let fresh = dir.join("scratch/out.wasm");
    link(&fresh, OsStr::new("0"));
    assert!(std::fs::read(&output).unwrap() == std::fs::read(&fresh).unwrap(), "{flags:?}: {log}");
    let mut image = output;
    if flags.contains(&"-r") {
        let executable = dir.join("executable.wasm");
        let result = run(&["--no-entry", "--export=result"], &[image], &executable, OsStr::new("0"));
        assert!(result.status.success(), "{}", stderr(&result));
        image = executable;
    }
    assert_eq!(execute(&image, "e.result()", "{}").as_i64(), Some(expected), "{flags:?}");
}

/// 130 function types, so that the edited object's types move to indices
/// with longer LEBs.
fn padding_types() -> Vec<Vec<u8>> {
    (0..130).map(|n| func(&vec![I32; n], &[])).collect()
}

fn padding(dir: &Path, spec: GcObject) -> PathBuf {
    gc_object(dir, "padding", &spec)
}

fn padding_data() -> Vec<Vec<u8>> {
    vec![vec![0; 4]; 130]
}

fn nops(count: usize) -> Vec<u8> {
    vec![0x01; count]
}

/// `struct.new` of `value` and `struct.get` of its field, type 0.
fn struct_body(prefix: &[u8], value: i64) -> Body<'static> {
    Body::new()
        .op(&[prefix, b"\x41", &signed(value)[..], b"\xfb\x00"].concat())
        .index(6, Target::Index(0), 0)
        .op(b"\xfb\x02")
        .index(6, Target::Index(0), 0)
        .op(b"\x00")
        .end()
}

/// `array.new_data` of passive segment `segment` and `array.get`, type 0.
fn array_body(prefix: &[u8], segment: u32) -> Body<'static> {
    Body::new()
        .op(&[prefix, b"\x41\x00\x41\x01\xfb\x09"].concat())
        .index(6, Target::Index(0), 0)
        .data_index(segment)
        .op(b"\x41\x00\xfb\x0b")
        .index(6, Target::Index(0), 0)
        .end()
}

/// A function `grow` whose body is `count` nops.
fn grow(dir: &Path, count: usize) -> PathBuf {
    let spec = GcObject {
        types: vec![func(&[], &[])],
        functions: vec![("grow", 0, Body::new().op(&nops(count)).end())],
        modern: false,
        ..GcObject::default()
    };
    gc_object(dir, "grow", &spec)
}

/// `ref.func` keeps `foo` live without invoking it. A different declaration
/// of `foo` becomes a direct-call dependency even in collected code. Both
/// generations keep `code_ref_funcs` true: that object-wide flag alone
/// cannot prove which declarations became direct calls.
#[test]
fn collected_function_relocations_still_prove_signature_selection() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    let first = gc_object(
        dir,
        "first",
        &GcObject {
            types: vec![func(&[], &[I32])],
            functions: vec![(
                "result",
                0,
                Body::new().op(b"\xd2").index(0, Target::Symbol("foo"), 0).op(b"\x1a\x41\x2a").end(),
            )],
            imports: vec![("foo", 0)],
            modern: false,
            ..GcObject::default()
        },
    );
    let flags = ["--threads=1", "--stats", "--incremental", "--no-entry", "--export=result", "--allow-undefined"];
    let (output, fresh) = (dir.join("out.wasm"), dir.join("scratch/out.wasm"));
    for (step, (direct, count, address)) in
        [(false, 0, "foo"), (false, 1, "bar"), (true, 1, "foo"), (false, 2, "foo"), (true, 2, "foo")]
            .into_iter()
            .enumerate()
    {
        let body = Body::new().op(&nops(count));
        let body = if direct {
            body.op(b"\x41\x00\x10").index(0, Target::Symbol("foo"), 0)
        } else {
            body.op(b"\x41").index(1, Target::Symbol(address), u32::from(address == "bar")).op(b"\x1a")
        };
        let other = Body::new().op(b"\xd2").index(0, Target::Symbol("bar"), 1).op(b"\x1a").end();
        let edit = gc_object(
            dir,
            "edit",
            &GcObject {
                types: vec![func(&[I32], &[]), func(&[], &[])],
                functions: vec![("dead", 1, body.end()), ("also_dead", 1, other)],
                imports: vec![("foo", 0), ("bar", 1)],
                modern: false,
                ..GcObject::default()
            },
        );
        let objects = [first.clone(), edit];
        let cached = run(&flags, &objects, &output, dir.join("cache").as_os_str());
        let scratch = run(&flags, &objects, &fresh, OsStr::new("0"));
        let log = stderr(&cached);
        assert_eq!(cached.status.code(), scratch.status.code(), "step {step}: {log}");
        if direct {
            assert!(!cached.status.success(), "step {step}: {log}");
            assert!(log.contains("function signature mismatch: foo"), "step {step}: {log}");
            assert!(stderr(&scratch).contains("function signature mismatch: foo"), "step {step}");
            assert!(!log.contains("patch-link:"), "step {step}: {log}");
        } else {
            assert!(cached.status.success(), "step {step}: {log}");
            assert!(std::fs::read(&output).unwrap() == std::fs::read(&fresh).unwrap(), "step {step}");
            assert_eq!(log.contains("patch-link:"), step > 0, "step {step}: {log}");
        }
    }
}

#[test]
fn struct_type_operands_follow_shifted_fields_and_slots() {
    for mode in PLAIN_AND_PARTIAL {
        let Some(temp) = scratch() else { return };
        let dir = temp.path();
        let padding = padding(dir, GcObject { types: padding_types(), ..GcObject::default() });
        for (step, (value, count)) in [(42, 0), (43, 1), (44, 128), (42, 0)].into_iter().enumerate() {
            let spec = GcObject {
                types: vec![STRUCT.to_vec(), func(&[], &[I32])],
                functions: vec![("result", 1, struct_body(&nops(count), value))],
                ..GcObject::default()
            };
            let edit = gc_object(dir, "edit", &spec);
            check_link(dir, &[padding.clone(), edit], value, step > 0, &[], mode);
        }
    }
}

#[test]
fn typed_locals_and_call_ref_keep_current_type_and_function_bindings() {
    for mode in PLAIN_AND_PARTIAL {
        let Some(temp) = scratch() else { return };
        let dir = temp.path();
        let padding = padding(dir, GcObject { types: padding_types(), ..GcObject::default() });
        for (step, (value, count)) in [(42, 0), (43, 1), (44, 128), (42, 0)].into_iter().enumerate() {
            let callee = Body::new().op(&[b"\x41", &signed(value)[..]].concat()).end();
            let body = Body::with_locals(b"\x01\x01\x63")
                .index(6, Target::Index(0), 0)
                .op(&[&nops(count), &b"\xd2"[..]].concat())
                .index(0, Target::Symbol("callee"), 0)
                .op(b"\x21\x00\x20\x00\x14")
                .index(6, Target::Index(0), 0)
                .end();
            let spec = GcObject {
                types: vec![func(&[], &[I32])],
                functions: vec![("callee", 0, callee), ("result", 0, body)],
                ..GcObject::default()
            };
            let edit = gc_object(dir, "edit", &spec);
            check_link(dir, &[padding.clone(), edit], value, step > 0, &[], mode);
        }
    }
}

#[test]
fn type_metadata_change_replans_then_patches_the_new_generation() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    for (step, (mutable, value)) in [(0, 42), (1, 43), (1, 44), (0, 42)].into_iter().enumerate() {
        let spec = GcObject {
            types: vec![vec![0x5f, 0x01, 0x7f, mutable], func(&[], &[I32])],
            functions: vec![("result", 1, struct_body(&[], value))],
            ..GcObject::default()
        };
        let edit = gc_object(dir, "edit", &spec);
        check_link(dir, &[edit], value, step == 2, &[], &[]);
    }
}

#[test]
fn runtime_segment_operands_keep_their_output_indices_after_growth() {
    for mode in PLAIN_AND_PARTIAL {
        let Some(temp) = scratch() else { return };
        let dir = temp.path();
        let padding = padding(dir, GcObject { types: padding_types(), data: padding_data(), ..GcObject::default() });
        for (step, count) in [0, 1, 128, 0].into_iter().enumerate() {
            let spec = GcObject {
                types: vec![ARRAY.to_vec(), func(&[], &[I32])],
                functions: vec![("result", 1, array_body(&nops(count), 0))],
                data: vec![b"\x2a\0\0\0".to_vec()],
                ..GcObject::default()
            };
            let edit = gc_object(dir, "edit", &spec);
            check_link(dir, &[padding.clone(), edit], 42, step > 0, &["--no-gc-sections"], mode);
        }
    }
}

#[test]
fn runtime_segment_binding_change_replans_then_patches() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    let padding = padding(dir, GcObject { types: vec![func(&[], &[])], data: padding_data(), ..GcObject::default() });
    for (step, (segment, count)) in [(0, 0), (1, 1), (1, 2), (0, 0)].into_iter().enumerate() {
        let spec = GcObject {
            types: vec![ARRAY.to_vec(), func(&[], &[I32])],
            functions: vec![("result", 1, array_body(&nops(count), segment))],
            data: vec![b"\x2a\0\0\0".to_vec(), b"\x2b\0\0\0".to_vec()],
            ..GcObject::default()
        };
        let edit = gc_object(dir, "edit", &spec);
        check_link(dir, &[padding.clone(), edit], 42 + i64::from(segment), step == 2, &["--no-gc-sections"], &[]);
    }
}

#[test]
fn element_operands_follow_merged_segment_indices() {
    for mode in PLAIN_AND_PARTIAL {
        let Some(temp) = scratch() else { return };
        let dir = temp.path();
        let elements = vec![b"\x05\x70\x00".to_vec(); 130];
        let padding = padding(dir, GcObject { types: padding_types(), elements, ..GcObject::default() });
        let array = [b"\x5e", &reference(0, true)[..], b"\x01"].concat();
        let element = [b"\x05", &reference(0, true)[..], b"\x01\xd2\x00\x0b"].concat();
        for (step, count) in [0, 1, 128, 0].into_iter().enumerate() {
            let body = Body::new()
                .op(&[&nops(count), &b"\x41\x00\x41\x01\xfb\x0a"[..]].concat())
                .index(6, Target::Index(1), 1)
                .data_index(0)
                .op(b"\x41\x00\xfb\x0b")
                .index(6, Target::Index(1), 1)
                .op(b"\xd4\x14")
                .index(6, Target::Index(0), 0)
                .end();
            let spec = GcObject {
                types: vec![func(&[], &[I32]), array.clone()],
                functions: vec![("hidden", 0, Body::new().op(b"\x41\x2a").end()), ("result", 0, body)],
                elements: vec![element.clone()],
                ..GcObject::default()
            };
            let edit = gc_object(dir, "edit", &spec);
            check_link(dir, &[padding.clone(), edit], 42, step > 0, &["--no-gc-sections"], mode);
        }
    }
}

#[test]
fn passive_payload_updates_follow_recorded_segment_placement() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    let padding = padding(dir, GcObject { types: vec![func(&[], &[])], data: padding_data(), ..GcObject::default() });
    for (step, value) in [42u8, 43, 44, 42].into_iter().enumerate() {
        let spec = GcObject {
            types: vec![ARRAY.to_vec(), func(&[], &[I32])],
            functions: vec![("result", 1, array_body(&[], 0))],
            data: vec![vec![value, 0, 0, 0]],
            ..GcObject::default()
        };
        let edit = gc_object(dir, "edit", &spec);
        check_link(dir, &[padding.clone(), edit], i64::from(value), step > 0, &["--no-gc-sections"], &[]);
    }
}

#[test]
fn unchanged_custom_function_offsets_follow_code_growth() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    let fixed = gc_object(
        dir,
        "fixed",
        &GcObject {
            types: vec![func(&[], &[]), func(&[], &[I32])],
            functions: vec![("result", 1, Body::new().op(b"\x41\x2a").end())],
            imports: vec![("grow", 0)],
            offsets: vec![("result", 1), ("grow", -1)],
            ..GcObject::default()
        },
    );
    for mode in FINAL_EMITTED_AND_PARTIAL {
        for (step, count) in [0, 1, 128, 0].into_iter().enumerate() {
            let grow = grow(dir, count);
            check_link(dir, &[grow, fixed.clone()], 42, step > 0, &["--no-gc-sections"], mode);
        }
    }
}

#[test]
fn function_offset_fields_move_with_changed_code_and_target_bodies() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    for (step, count) in [0, 1, 128, 0].into_iter().enumerate() {
        let grow = grow(dir, count);
        let body = Body::new()
            .op(&[&nops(count), &b"\x43"[..]].concat())
            .reloc(8, "target", 0)
            .op(b"\0\0\0\0\x1a\x41\x2a")
            .end();
        let spec = GcObject {
            types: vec![func(&[], &[I32])],
            functions: vec![("target", 0, Body::new().op(b"\x41\x07").end()), ("result", 0, body)],
            modern: false,
            ..GcObject::default()
        };
        let fixed = gc_object(dir, "fixed", &spec);
        check_link(dir, &[grow, fixed], 42, step > 0, &["--no-gc-sections"], &[]);
    }
}

#[test]
fn function_relative_addends_follow_segment_width_edits() {
    let Some(temp) = scratch() else { return };
    let dir = temp.path();
    for mode in FINAL_EMITTED_AND_PARTIAL {
        let spec = GcObject {
            types: vec![func(&[], &[I32])],
            imports: vec![("result", 0)],
            data: padding_data(),
            offsets: vec![("result", 13)],
            modern: false,
            ..GcObject::default()
        };
        let fixed = gc_object(dir, "fixed", &spec);
        for (step, count) in [0, 2, 128, 0].into_iter().enumerate() {
            let spec = GcObject {
                types: vec![ARRAY.to_vec(), func(&[], &[I32])],
                functions: vec![("result", 1, array_body(&nops(count), 0))],
                data: vec![b"\x2a\0\0\0".to_vec()],
                ..GcObject::default()
            };
            let edit = gc_object(dir, "edit", &spec);
            check_link(dir, &[fixed.clone(), edit], 42, step > 0, &["--no-gc-sections"], mode);
        }
    }
}
