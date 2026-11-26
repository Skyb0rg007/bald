#![cfg(target_os = "linux")]
use std::path::Path;

use crate::w4_support::{
    IMPORT_DYNAMIC, LINKERS, W4, custom_sections, differential_linkers, execute, listing, payload, read_leb, stderr,
};
use bald_test_support_wasm_objects::{Linker, blob, cat, name, node_runs_wasm64, parts, read_u, section, u, write};
use serde_json::json;

const MAGIC: &[u8] = b"\0asm\x01\0\0\0";

/// -O2 folds the index bias into `i32.const arr-1200`, and the data pointer
/// is below address 0. Like wasm-ld, signed and fixed-width address fields
/// wrap instead of overflowing.
#[test]
fn negative_memory_address_offsets() {
    let Some(t) = W4::new(&[]) else { return };
    let source = "static int arr[400]={1,2,3}; int get(int i){return arr[i-300];} int *volatile q=arr-350; int via(int i){return q[i];}";
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let target: &[&str] = if wide { &["-O2", "--target=wasm64"] } else { &["-O2"] };
        let obj = t.obj("negative_offsets", source, target);
        let width: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        let flags = [&["--export=get", "--export=via"], width].concat();
        t.compare_with(
            &differential_linkers(wide),
            &[obj],
            &flags,
            "[e.get(300),e.get(302),e.via(350),e.via(351)]",
            json!([1, 3, 1, 2]),
            "{}",
        );
    }
}

/// Zeroing imported .bss also adds `__wasm_init_memory`;
/// `__wasm_apply_data_relocs` must still reach its own body.
#[test]
fn apply_data_relocs_reference_after_memory_init() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj(
        "apply_relocs",
        "int zeros[10]; int x=5; int *px=&x; void set(int v){zeros[1]=v;} int get(void){return zeros[1]+*px;}",
        &["-fPIC", "-mbulk-memory"],
    );
    for linker in LINKERS {
        let flags = ["--experimental-pic", "--shared", "--export=set", "--export=get"];
        let out = t.link(std::slice::from_ref(&obj), &flags, linker);
        let expression = "[a.get(),(a.set(10),a.__wasm_apply_data_relocs(),a.get())]";
        assert_eq!(t.shared_execute(&out, expression, false, 0), json!([5, 15]), "{linker:?}");
    }
}

/// Current wasm-ld synthesizes `__wasm_apply_data_relocs` after symbol
/// resolution: a reference to it is an undefined symbol, an error unless the
/// policy imports it, even beside the linker's own export.
#[test]
fn apply_data_relocs_references_stay_undefined() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.obj(
        "apply_reference",
        "extern void __wasm_apply_data_relocs(void); int x=5; int *px=&x;
         int get(void){__wasm_apply_data_relocs(); return *px;}",
        &["-fPIC"],
    );
    for mode in [&["--shared"][..], &["--pie", "--import-memory"]] {
        let mut seen = Vec::new();
        for linker in LINKERS {
            let flags = [mode, &["--export=get"]].concat();
            let failed = t.try_link(linker, std::slice::from_ref(&obj), &flags, &t.path("reference.wasm"));
            assert!(stderr(&failed).contains("undefined symbol: __wasm_apply_data_relocs"), "{mode:?} {linker:?}");
            let flags = [mode, &[IMPORT_DYNAMIC, "--export=get"]].concat();
            let (mut imports, exports) = listing(&t.link(std::slice::from_ref(&obj), &flags, linker));
            imports.sort();
            seen.push((imports, exports));
        }
        assert_eq!(seen[0], seen[1], "{mode:?}");
        assert!(seen[0].0.iter().any(|i| i == "env.__wasm_apply_data_relocs:function"), "{mode:?}");
        assert!(seen[0].1.iter().any(|e| e == "__wasm_apply_data_relocs"), "{mode:?}");
    }
}

/// A table-index relocation outside code and data does not give a function a
/// table slot; wasm-ld writes 0 there.
#[test]
fn table_index_relocation_in_custom_section() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.assembled(
        "custom_table_index",
        r#"
.functype f () -> (i32)
.section .text.f,"",@
.globl f
.type f,@function
f:
.functype f () -> (i32)
i32.const 42
end_function
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
call f
end_function
.section .custom_section.mysec,"",@
.int32 f
.int32 f@FUNCINDEX
"#,
        &[],
    );
    // The assembler emits FUNCTION_OFFSET_I32 for `.int32 f`; turn it into
    // TABLE_INDEX_I32 (kind 2), as other producers can emit.
    let label = name("reloc.mysec");
    let patched: Vec<_> = parts(&obj)
        .into_iter()
        .map(|(kind, data)| {
            if kind != 0 || !data.starts_with(&label) {
                return (kind, data);
            }
            let (_, pos) = read_u(&data, label.len());
            let (count, pos) = read_u(&data, pos);
            // Type 8, offset 0, symbol 0, addend 0; kind 2 has no addend.
            assert_eq!((count, &data[pos..pos + 4]), (2, &b"\x08\0\0\0"[..]));
            (kind, cat(&[&data[..pos], b"\x02\0\0", &data[pos + 4..]]))
        })
        .collect();
    write(&obj, &patched);
    for linker in LINKERS {
        let out = t.link(std::slice::from_ref(&obj), &["--export=result"], linker);
        assert_eq!(execute(&out, "e.result()", "{}"), 42);
        assert_eq!(custom_sections(&out)["mysec"], [0; 8], "{linker:?}");
    }
}

/// The containing chunk is second in the object but sorts before `target`,
/// and its two relocations have different offsets within that chunk.
#[test]
fn local_relative_data_relocations_use_containing_chunk() {
    let Some(t) = W4::new(&[]) else { return };
    let obj = t.assembled(
        "local_relative",
        ".section .data.z_target,\"\",@\n.globl target\ntarget:\n.int32 42\n.size target, 4\n\
         .section .data.a_delta,\"\",@\n.globl delta\ndelta:\n.int32 target - .\n.int32 target - .\n.size delta, 8\n",
        &[],
    );
    let entry = t.obj(
        "read_relative",
        "extern int delta[2]; int result(void) {\
         return *(int*)((char*)&delta[0]+delta[0])+*(int*)((char*)&delta[1]+delta[1]);}",
        &[],
    );
    for flags in [&["--export=result"][..], &["--export=result", "--emit-relocs"]] {
        t.compare(&[entry.clone(), obj.clone()], flags, "e.result()", json!(84), "{}");
    }
}

#[test]
fn compressed_relocations() {
    let Some(t) = W4::new(&[]) else { return };
    let a = t.obj(
        "calls",
        &format!("extern int helper(int); int result(int n) {{{}return n;}}", "n=helper(n);".repeat(25)),
        &["-g"],
    );
    let b = t.obj("helper", "int helper(int n) { return n+1; }", &["-g"]);
    let inputs = [a, b];
    let flags = ["--export=result", "--strip-debug"];
    let normal = std::fs::metadata(t.link(&inputs, &flags, Linker::Bald)).unwrap().len();
    let compressed_flags = [&flags[..], &["--compress-relocations"]].concat();
    t.compare(&inputs, &compressed_flags, "e.result(17)", json!(42), "{}");
    let compressed = std::fs::metadata(t.link(&inputs, &compressed_flags, Linker::Bald)).unwrap().len();
    assert!(compressed < normal - 90, "{compressed} {normal}");
    let preserved = t.path("preserved.wasm");
    std::fs::write(&preserved, b"previous").unwrap();
    let failed = t.try_link(Linker::Bald, &inputs, &["--export=result", "--compress-relocations"], &preserved);
    assert!(!failed.status.success());
    assert_eq!(std::fs::read(&preserved).unwrap(), b"previous");
}

#[test]
fn compressed_pic_function_addresses() {
    let Some(t) = W4::new(&[]) else { return };
    let a = t.obj(
        "pic",
        "int twice(int n) { return n*2; } int (*volatile ptr)(int)=twice; int result(void) { return ptr(21); }",
        &["-fPIC"],
    );
    let flags = ["--export=result", "--strip-all", "--compress-relocations", "--table-base=127"];
    t.compare(&[a], &flags, "e.result()", json!(42), "{}");
}

/// The start of the first function body (after its size) and its size.
fn first_body(out: &Path) -> (usize, usize) {
    let code = payload(out, 10);
    let (_, pos) = read_u(&code, 0);
    let (size, pos) = read_u(&code, pos);
    (pos, size as usize)
}

/// wasm-ld (still 23) leaves custom function-offset addends stale under
/// compression, so the fixture is checked with it uncompressed and with
/// bald's remapping compressed.
#[test]
fn compressed_function_offset_metadata() {
    let Some(t) = W4::new(&[]) else { return };
    let body = cat(&[b"\0", &b"\x10\x81\x80\x80\x80\0\x1a".repeat(25), b"\x41\x2a\x0b"]);
    let code = cat(&[b"\x02", &blob(&body), &blob(b"\0\x41\0\x0b")]);
    let symbols = cat(&[b"\x02\0\0\0", &name("result"), b"\0\0\x01", &name("helper")]);
    let reloc: Vec<u8> =
        cat(&[b"\x02\x19", &(0..25).flat_map(|i| cat(&[b"\0", &u(5 + i * 7), b"\x01"])).collect::<Vec<_>>()]);
    // 179 as signed LEB128; points one past the original first function body.
    let anchor = b"\x03\x01\x08\0\0\xb3\x01";
    let obj = t.path("offsets.o");
    std::fs::write(
        &obj,
        cat(&[
            MAGIC,
            &section(1, b"\x01\x60\0\x01\x7f"),
            &section(3, b"\x02\0\0"),
            &section(10, &code),
            &section(0, &cat(&[&name("anchors"), &[0; 4]])),
            &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
            &section(0, &cat(&[&name("reloc.CODE"), &reloc])),
            &section(0, &cat(&[&name("reloc.anchors"), anchor])),
        ]),
    )
    .unwrap();
    for (linker, compress) in [(Linker::Bald, true), (Linker::Lld, false)] {
        let mut flags = vec!["--export=result", "--strip-debug"];
        if compress {
            flags.push("--compress-relocations");
        }
        let out = t.link(std::slice::from_ref(&obj), &flags, linker);
        assert_eq!(execute(&out, "e.result()", "{}"), 42);
        let (start, size) = first_body(&out);
        let anchors = &custom_sections(&out)["anchors"];
        assert_eq!(
            u32::from_le_bytes(anchors[anchors.len() - 4..].try_into().unwrap()) as usize,
            start + size,
            "{linker:?}"
        );
    }
}

#[test]
fn retained_function_offset_signed_addends() {
    let Some(t) = W4::new(&[]) else { return };
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let (width, kind) = if wide { (8, 22u8) } else { (4, 8u8) };
        let obj = t.path("signed_offsets.o");
        let body = b"\x00\x10\x81\x80\x80\x80\x00\x1a\x41\x2a\x0b";
        let symbols = cat(&[b"\x02\x00\x00\x00", &name("result"), b"\x00\x00\x01", &name("helper")]);
        std::fs::write(
            &obj,
            cat(&[
                MAGIC,
                &section(1, b"\x01\x60\x00\x01\x7f"),
                &section(
                    2,
                    &cat(&[b"\x01", &name("env"), &name("__linear_memory"), &[2, if wide { 4 } else { 0 }, 0]]),
                ),
                &section(3, b"\x02\x00\x00"),
                &section(10, &cat(&[b"\x02", &blob(body), &blob(b"\x00\x41\x00\x0b")])),
                &section(0, &cat(&[&name("anchors"), &vec![0; width * 2]])),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
                &section(0, &cat(&[&name("reloc.CODE"), b"\x03\x01\x00\x04\x01"])),
                &section(0, &cat(&[&name("reloc.anchors"), &[4, 2, kind, 0, 0, 0x7f, kind, width as u8, 0, 7]])),
            ]),
        )
        .unwrap();
        let width_flag: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for partial in [false, true] {
            let inputs = if partial {
                vec![t.partial(std::slice::from_ref(&obj), width_flag, Linker::Bald)]
            } else {
                vec![obj.clone()]
            };
            // LLVM's compressed custom-section addends are tested separately:
            // its uncompressed output is the reference for signed addends.
            for (linker, compressed) in [(Linker::Lld, false), (Linker::Bald, false), (Linker::Bald, true)] {
                let context = format!("wide {wide} partial {partial} {linker:?} compressed {compressed}");
                let mut flags = vec!["--export=result", "--emit-relocs", "--strip-debug"];
                if compressed {
                    flags.push("--compress-relocations");
                }
                flags.extend(width_flag);
                let out = t.link(&inputs, &flags, linker);
                assert_eq!(execute(&out, "e.result()", "{}"), 42, "{context}");
                let (start, _) = first_body(&out);
                let sections = custom_sections(&out);
                let anchors: Vec<u64> = sections["anchors"]
                    .chunks(width)
                    .map(|chunk| chunk.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte)))
                    .collect();
                let after = if compressed { 3 } else { 7 };
                assert_eq!(anchors, [start as u64 - 1, (start + after) as u64], "{context}");
                let relocs = &sections["reloc.anchors"];
                let (_, mut p) = read_u(relocs, 0);
                let (count, next) = read_u(relocs, p);
                p = next;
                assert_eq!(count, 2, "{context}");
                let mut addends = Vec::new();
                for _ in 0..count {
                    p += 1;
                    p = read_u(relocs, p).1;
                    p = read_u(relocs, p).1;
                    let (addend, next) = read_leb(relocs, p, true);
                    p = next;
                    addends.push(addend);
                }
                assert_eq!(addends, [-1, after as i128], "{context}");
            }
        }
    }
}

#[test]
fn retained_section_offset_negative_addend() {
    let Some(t) = W4::new(&[]) else { return };
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let target: &[&str] = if wide { &["--target=wasm64"] } else { &[] };
        let main = t.obj("section_main", "int result(void){return 42;}", target);
        let prefix = cat(&[
            MAGIC,
            &section(2, &cat(&[b"\x01", &name("env"), &name("__linear_memory"), &[2, if wide { 4 } else { 0 }, 0]])),
        ]);
        let pad = t.path("section_pad.o");
        std::fs::write(
            &pad,
            cat(&[
                &prefix,
                &section(0, &cat(&[&name("target"), b"pad!"])),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, b"\x00")])),
            ]),
        )
        .unwrap();
        let obj = t.path("section_offsets.o");
        std::fs::write(
            &obj,
            cat(&[
                &prefix,
                &section(0, &cat(&[&name("target"), b"body"])),
                &section(0, &cat(&[&name("anchor"), &[0; 4]])),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, b"\x01\x03\x02\x01")])),
                &section(0, &cat(&[&name("reloc.anchor"), b"\x02\x01\x09\x00\x00\x7f"])),
            ]),
        )
        .unwrap();
        let width: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for partial in [false, true] {
            for linker in [Linker::Lld, Linker::Bald] {
                let objects = vec![main.clone(), pad.clone(), obj.clone()];
                let inputs = if partial { vec![t.partial(&objects, width, linker)] } else { objects };
                let out = t.link(&inputs, &[&["--export=result", "--emit-relocs"], width].concat(), linker);
                assert_eq!(execute(&out, "e.result()", "{}"), 42);
                let sections = custom_sections(&out);
                let value = u32::from_le_bytes(sections["anchor"][..4].try_into().unwrap());
                assert_eq!(value, 3, "wide {wide} partial {partial} {linker:?}");
                // LLVM may omit custom relocation metadata from final output.
                // Bald must retain the correctly rebased addend.
                if linker == Linker::Bald {
                    assert_eq!(sections["reloc.anchor"].last(), Some(&3), "wide {wide} partial {partial}");
                }
            }
        }
    }
}

#[test]
fn global_initializer_indices_are_remapped() {
    let Some(t) = W4::new(&[]) else { return };
    let object = |prefix: &str| {
        let symbols = cat(&[
            b"\x03\0\0\0",
            &name(&format!("{prefix}_read")),
            b"\x02\x50\0",
            &name(prefix),
            b"\x02\0\x01",
            &name(&format!("{prefix}_copy")),
        ]);
        let path = t.path(&format!("{prefix}.o"));
        std::fs::write(
            &path,
            cat(&[
                MAGIC,
                &section(1, b"\x01\x60\0\x01\x7f"),
                &section(2, &cat(&[b"\x01", &name("env"), &name(prefix), b"\x03\x7f\0"])),
                &section(3, b"\x01\0"),
                &section(6, b"\x01\x7f\0\x23\0\x0b"),
                &section(10, b"\x01\x08\0\x23\x81\x80\x80\x80\0\x0b"),
                &section(0, &cat(&[&name("linking"), b"\x02", &section(8, &symbols)])),
                &section(0, &cat(&[&name("reloc.CODE"), b"\x04\x01\x07\x04\x02"])),
            ]),
        )
        .unwrap();
        path
    };
    let objects = vec![object("left"), object("right")];
    for inputs in [objects.clone(), vec![t.partial(&objects, &[], Linker::Bald)]] {
        let out = t.link(&inputs, &["--export=left_read", "--export=right_read", "--allow-undefined"], Linker::Bald);
        assert_eq!(execute(&out, "[e.left_read(),e.right_read()]", "{env:{left:7,right:42}}"), json!([7, 42]));
    }
}
