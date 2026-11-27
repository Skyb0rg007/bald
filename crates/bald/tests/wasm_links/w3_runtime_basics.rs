//! Constructors, weak undefined symbols, C++ COMDATs, globals and data
//! segment forms that run the same after bald and wasm-ld.
#![cfg(target_os = "linux")]

use crate::w3_support::{W, p, run_ok, sorted_function_names, wide_flag, wide_target, widths};
use bald_test_support_wasm_objects::{LINKERS, Linker, parts, read_u, u, write};
use serde_json::json;
use std::process::Command;

const BALD: Linker = Linker::Bald;

#[test]
fn automatic_constructor_wrappers_run_constructors_once() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "a",
        "volatile int x; __attribute__((constructor)) void init(void) { x += 21; } int result(int y) { return x+y; }",
        &[],
    );
    t.compare(&[&a], &["--export=result"], "[e.result(1), e.result(1)]", json!([22, 43]));
}

#[test]
fn weak_undefined_function_and_data() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "a",
        "__attribute__((weak)) extern int absent(void); __attribute__((weak)) extern int data; \
         int result(void) { return (absent ? absent() : 21) + (&data ? data : 21); }",
        &[],
    );
    t.compare(&[&a], &["--export=result"], "e.result()", json!(42));
    // wasm-ld defines the weak function as a hidden stub, so --export finds
    // it but exports nothing; undefined data is still an error.
    t.compare(&[&a], &["--export=result", "--export=absent"], "Object.keys(e).sort()", json!(["memory", "result"]));
    // Trap stubs are named for what they stand in for, demangled behind
    // their prefix, never as the missing function itself.
    let stubs = t.obj(
        "stubs",
        "__attribute__((weak)) extern int absent(void) __asm__(\"_Z6absentv\"); \
         extern int value(void) __asm__(\"_Z5valuev\"); int stubs(void) { return (absent ? absent() : 0) + value(); }",
        &[],
    );
    let definition =
        t.obj("stub_value", "double value(double x) __asm__(\"_Z5valuev\"); double value(double x) { return x; }", &[]);
    let names =
        LINKERS.map(|linker| sorted_function_names(&t.link(&[&stubs, &definition], &["--export=stubs"], linker)));
    assert_eq!(names[0], names[1]);
    assert!(names[0].iter().any(|n| n == "undefined_weak:absent()"), "{:?}", names[0]);
    for linker in LINKERS {
        let result = t.run(linker, &["--no-entry", "--export=data", p(&a), "-o", p(&t.path("weak-data.wasm"))]);
        assert!(!result.ok(), "{linker:?}");
    }
}

#[test]
fn cpp_comdat_groups_fold_directly_and_from_archives() {
    let Some(t) = W::new() else { return };
    let objects: Vec<_> = [
        ("a", "extern \"C\" int helper(); extern \"C\" int result() { return twice(10)+helper(); }"),
        ("b", "extern \"C\" int helper() { return twice(11); }"),
    ]
    .iter()
    .map(|(name, code)| {
        let source = t.path(&format!("{name}.cc"));
        std::fs::write(
            &source,
            format!("template<class T> __attribute__((noinline)) T twice(T x) {{ return x*2; }} {code}"),
        )
        .unwrap();
        let obj = source.with_extension("o");
        run_ok(
            Command::new("clang")
                .args(["--target=wasm32-unknown-unknown", "-O1", "-fno-exceptions", "-c"])
                .arg(&source)
                .arg("-o")
                .arg(&obj),
        );
        obj
    })
    .collect();
    for gc in ["--gc-sections", "--no-gc-sections"] {
        t.compare(&[&objects[0], &objects[1]], &["--export=result", gc], "e.result()", json!(42));
        // The second COMDAT arrives during archive extraction, after the
        // first object's symbol presence has already been cached.
        let archive = t.archive("comdat.a", &[&objects[1]]);
        t.compare(&[&objects[0], &archive], &["--export=result", gc], "e.result()", json!(42));
    }
}

#[test]
fn defined_and_imported_globals() {
    let Some(t) = W::new() else { return };
    let source = t.path("globals.s");
    std::fs::write(
        &source,
        "\n.globl result\n.globl counter\n.globaltype counter, i32\n.globaltype external, i32, immutable\n\
         .globaltype __stack_pointer, i32\nresult:\n  .functype result (i32) -> (i32)\n  local.get 0\n\
         \x20 global.set counter\n  global.get __stack_pointer\n  drop\n  global.get counter\n  global.get external\n\
         \x20 i32.add\n  end_function\ncounter:\n.section .custom_section.target_features,\"\",@\n.int8 1\n.int8 43\n\
         .int8 15\n.ascii \"mutable-globals\"\n",
    )
    .unwrap();
    let obj = source.with_extension("o");
    run_ok(
        Command::new("clang")
            .args(["--target=wasm32-unknown-unknown", "-mmutable-globals", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&obj),
    );
    t.compare_with(
        &[&obj],
        &["--export=result", "--export=counter", "--allow-undefined"],
        "[e.result(21),e.counter.value]",
        json!([42, 21]),
        "{env:{external:21}}",
    );
}

#[test]
fn passive_and_explicit_memory_data_objects() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let obj = t.obj("data_forms", "int data=42; int result(void){return data;}", wide_target(wide));
        for flag in [1, 2] {
            let mut rewritten = parts(&obj);
            for (kind, payload) in &mut rewritten {
                if *kind != 11 {
                    continue;
                }
                let (count, q) = read_u(payload, 0);
                assert_eq!(count, 1);
                let (old, begin) = read_u(payload, q);
                assert_eq!(old, 0);
                let q = read_u(payload, begin + 1).1;
                assert_eq!(payload[q], 11);
                let expression = &payload[begin..q + 1];
                let head = if flag == 2 { [&u(0)[..], expression].concat() } else { Vec::new() };
                *payload = [&u(1)[..], &u(flag), &head, &payload[q + 1..]].concat();
            }
            let changed = t.path(&format!("data-form-{flag}.o"));
            write(&changed, &rewritten);
            let flags = [&["--export=result"], wide_flag(wide)].concat();
            for linker in LINKERS {
                assert_eq!(
                    t.execute(&t.link(&[&changed], &flags, linker), "e.result()"),
                    42,
                    "{wide} {flag} {linker:?}"
                );
                let partial = t.partial(&[&changed], wide_flag(wide), linker);
                for consumer in LINKERS {
                    let out = t.link(&[&partial], &flags, consumer);
                    assert_eq!(t.execute(&out, "e.result()"), 42, "{wide} {flag} {linker:?} {consumer:?}");
                }
            }
        }
    }
}

#[test]
fn pic_bss_stores_no_zeros_with_bulk_memory() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let mut sizes = Vec::new();
        for bulk in ["-mno-bulk-memory", "-mbulk-memory"] {
            let obj = t.obj(
                "pic_zeros",
                "int zero[4096]; int data=21; int result(void){return data*2+zero[7];}",
                &[&["-fPIC", bulk], wide_target(wide)].concat(),
            );
            for linker in LINKERS {
                let out = t.link(&[&obj], &[&["--shared", "--export-all"], wide_flag(wide)].concat(), linker);
                let size = std::fs::metadata(&out).unwrap().len();
                assert_eq!(t.shared_execute_with(&out, "a.result()", "{}", wide, 85), 42, "{wide} {bulk} {linker:?}");
                if linker == BALD {
                    sizes.push(size);
                }
            }
        }
        assert!(sizes[1] + 12000 < sizes[0], "{wide}: {sizes:?}");
    }
}
