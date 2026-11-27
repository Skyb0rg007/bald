//! Archive symbol indexes, bitcode member metadata, conditional exports and
//! stub-library dependencies, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::harness::{W, execute, execute_with, p, run_ok, wide_flag, widths};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;

const BALD: Linker = Linker::Bald;
const LLD: Linker = Linker::Lld;

/// `original` with its 32-bit GNU symbol index rewritten as a `/SYM64/` one.
fn sym64_index(original: &[u8]) -> Vec<u8> {
    let size: usize = std::str::from_utf8(&original[56..66]).unwrap().trim().parse().unwrap();
    let body = &original[68..68 + size];
    let count = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    assert!(count > 0);
    let delta = 4 + 4 * count as u64;
    let mut body64 = (count as u64).to_be_bytes().to_vec();
    for i in 0..count {
        let offset = u32::from_be_bytes(body[4 + 4 * i..8 + 4 * i].try_into().unwrap());
        body64.extend((u64::from(offset) + delta).to_be_bytes());
    }
    body64.extend(&body[4 + 4 * count..]);
    let mut header = original[8..68].to_vec();
    header[..16].copy_from_slice(format!("{:<16}", "/SYM64/").as_bytes());
    header[48..58].copy_from_slice(format!("{:<10}", body64.len()).as_bytes());
    [&original[..8], &header, &body64, &original[68 + size..]].concat()
}

#[test]
fn bitcode_archive_metadata_checked_across_index_formats() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let target = crate::harness::wide_target(wide);
        let flags = [&["--export=result"], wide_flag(wide)].concat();
        for mode in ["-flto=full", "-flto=thin"] {
            let lto = [target, &[mode]].concat();
            let root = t.obj("indexed_root", "extern int helper(void); int result(void){return helper();}", target);
            let helper = t.obj("indexed_helper", "int helper(void){return 42;}", &lto);
            let unused = t.obj("indexed_unused", "extern int missing(void); int unused(void){return missing();}", &lto);
            let archive = t.archive("indexed.a", &[&unused, &helper]);
            let original = std::fs::read(&archive).unwrap();
            let count = u32::from_be_bytes(original[68..72].try_into().unwrap()) as usize;
            for contents in [original.clone(), sym64_index(&original)] {
                std::fs::write(&archive, contents).unwrap();
                t.compare(&[&root, &archive], &flags, "e.result()", json!(42));
            }
            // Bad index metadata falls back to the established member reader.
            let mut bad_offset = original.clone();
            bad_offset[72..76].copy_from_slice(&[0xff; 4]);
            let mut bad_name = original.clone();
            bad_name[72 + 4 * count] = 255;
            let fallback = t.path("fallback.wasm");
            for contents in [bad_offset, bad_name] {
                std::fs::write(&archive, contents).unwrap();
                let args =
                    [&["--no-entry", "--verbose"], &flags[..], &[p(&root), p(&archive), "-o", p(&fallback)]].concat();
                let result = t.run_ok(BALD, &args);
                assert!(!result.stderr.contains("using archive symbol index"), "{}", result.stderr);
                assert_eq!(execute(&fallback, "e.result()"), 42);
            }
            for options in [&["rcS"][..], &["--format=darwin", "rcs"], &["rcsT"]] {
                std::fs::remove_file(&archive).unwrap();
                run_ok(Command::new("llvm-ar").args(options).arg(&archive).arg(&unused).arg(&helper));
                t.compare(&[&root, &archive], &flags, "e.result()", json!(42));
            }
            // Metadata in unselected members must still be checked, like LLD:
            // a valid archive index cannot hide a damaged IR header.
            let member = std::fs::read(&unused).unwrap();
            let start = original.windows(member.len()).position(|w| w == member).unwrap();
            let mut damaged = original.clone();
            damaged[start + 4..start + 32].copy_from_slice(&[0xff; 28]);
            std::fs::write(&archive, damaged).unwrap();
            for extra in [&[][..], &["--export=unused"]] {
                for linker in LINKERS {
                    let output = t.path("previous.wasm");
                    std::fs::write(&output, b"previous output").unwrap();
                    let args =
                        [&["--no-entry"], &flags[..], extra, &[p(&root), p(&archive), "-o", p(&output)]].concat();
                    let result = t.run(linker, &args);
                    assert!(!result.ok(), "{wide} {mode} {extra:?} {linker:?}");
                    assert!(!result.stderr.contains("panicked"), "{}", result.stderr);
                    assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
                }
            }
        }
    }
}

#[test]
fn conditional_exports_extract_archive_definitions() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        let target: &[&str] = if wide { &["--target=wasm64-unknown-unknown"] } else { &[] };
        for mode in [None, Some("-flto=full"), Some("-flto=thin")] {
            let compile = [target, &mode.into_iter().collect::<Vec<_>>()].concat();
            let root = t.obj("conditional_root", "int result(void){return 1;}", &compile);
            let provider =
                t.obj("conditional_provider", "extern int leaf(void); int optional(void){return leaf();}", &compile);
            let weak = t.obj("conditional_weak", "__attribute__((weak)) int optional_weak(void){return 17;}", &compile);
            let leaf = t.obj("conditional_leaf", "int leaf(void){return 42;}", &compile);
            let unused =
                t.obj("conditional_unused", "extern int missing(void); int poison(void){return missing();}", &compile);
            let archive = t.archive("conditional.a", &[&unused, &weak, &leaf, &provider]);
            let stub = t.path("absent.so");
            std::fs::write(&stub, "#STUB\nabsent: poison\n").unwrap();
            let flags = [
                wide_flag(wide),
                &[
                    "--export=result",
                    "--export-if-defined=optional",
                    "--export-if-defined=optional_weak",
                    "--export-if-defined=absent",
                ],
            ]
            .concat();
            for inputs in [[&root, &stub, &archive], [&archive, &stub, &root]] {
                t.compare(
                    &inputs,
                    &flags,
                    "[e.result(),e.optional(),e.optional_weak(),e.absent===undefined,e.poison===undefined]",
                    json!([1, 42, 17, true, true]),
                );
            }
            let wrapper = t.obj(
                "conditional_wrapper",
                "extern int __real_optional(void); int __wrap_optional(void){return __real_optional()+1;}",
                &compile,
            );
            t.compare(
                &[&root, &wrapper, &archive],
                &[&flags[..], &["--wrap=optional"]].concat(),
                "[e.__wrap_optional(),e.optional===undefined]",
                json!([43, true]),
            );
            // A direct definition satisfies the optional export without
            // extracting a lazy alternate and its unresolved dependencies.
            let direct = t.obj("conditional_direct", "int poison(void){return 9;}", &compile);
            t.compare(
                &[&root, &direct, &archive],
                &[&flags[..], &["--export-if-defined=poison"]].concat(),
                "e.poison()",
                json!(9),
            );
            // An optional archive export does not hide real undefined references.
            for linker in LINKERS {
                let output = t.path("previous.wasm");
                std::fs::write(&output, b"previous output").unwrap();
                let args = [
                    &["--no-entry"],
                    &flags[..],
                    &["--export-if-defined=poison", p(&root), p(&archive), "-o", p(&output)],
                ]
                .concat();
                let result = t.run(linker, &args);
                assert!(result.failed(), "{}", result.stderr);
                assert!(result.stderr.contains("missing"), "{}", result.stderr);
                assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
            }
        }
    }
}

#[test]
fn conditional_constructor_dispatcher_export() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        for mode in [None, Some("-flto=full"), Some("-flto=thin")] {
            let flags = [crate::harness::wide_target(wide), &mode.into_iter().collect::<Vec<_>>()].concat();
            let obj = t.obj(
                "conditional_ctor",
                "static volatile int value; __attribute__((constructor)) void init(void){value++;} \
                 int result(void){return value;}",
                &flags,
            );
            t.compare(
                &[&obj],
                &[wide_flag(wide), &["--export=result", "--export-if-defined=__wasm_call_ctors"]].concat(),
                "[e.result(),(e.__wasm_call_ctors(),e.result())]",
                json!([0, 1]),
            );
        }
    }
}

#[test]
fn stub_dependency_closure_keeps_archive_and_import_order() {
    let Some(t) = W::new() else { return };
    let root = t.obj("stub_root", "extern int host(void); int result(void){return host();}", &[]);
    let glue = t.obj("stub_glue", "extern int host_second(void); int glue(void){return host_second();}", &[]);
    let leaf = t.obj("stub_leaf", "int leaf(void){return 42;}", &[]);
    let unused = t.obj("stub_unused", "extern int missing(void); int unused_bad_name(void){return missing();}", &[]);
    let archive = t.archive("stub_support.a", &[&unused, &leaf, &glue]);
    let stub = t.path("imports.so");
    // As in wasm-ld, a symbol without a colon has no dependencies.
    std::fs::write(&stub, "#STUB\nhost: glue\n  # indented comment\nhost_second: leaf,glue\nunused\n").unwrap();
    let imports = "{env:{host:()=>e.glue(),host_second:()=>e.leaf()}}";
    let expression = "[e.result(),e.glue(),e.leaf(),e.unused_bad_name===undefined]";
    for inputs in [[&root, &stub, &archive], [&archive, &stub, &root]] {
        for linker in LINKERS {
            let output = t.link(&inputs, &["--export-all"], linker);
            assert_eq!(execute_with(&output, expression, imports), json!([42, 42, 42, true]), "{linker:?}");
        }
    }
    // Bald's map replacement policy is last-definition-wins.
    std::fs::write(&stub, "#STUB\nhost: unused_bad_name\nhost: glue\nhost_second: leaf,glue\n").unwrap();
    let output = t.link(&[&root, &stub, &archive], &["--export-all"], BALD);
    assert_eq!(execute_with(&output, expression, imports), json!([42, 42, 42, true]));
}

#[test]
fn bitcode_archive_metadata_order_and_fallback() {
    let Some(t) = W::new() else { return };
    for wide in widths() {
        for mode in ["-flto=full", "-flto=thin"] {
            let flags = [if wide { "--target=wasm64" } else { "--target=wasm32" }, mode];
            let link_flags = wide_flag(wide);
            let main =
                t.obj("parallel_main", "extern int value17(void); int result(void){return value17()+25;}", &flags);
            let members: Vec<PathBuf> = (0..40)
                .map(|i| t.obj(&format!("parallel_{i}"), &format!("int value{i}(void){{return {i};}}"), &flags))
                .collect();
            // One selected member requires the serial producer-upgrade route.
            run_ok(
                Command::new("clang")
                    .args(flags)
                    .args(["-O1", "-c"])
                    .arg(members[17].with_extension("c"))
                    .arg("-o")
                    .arg(&members[17])
                    .env("LLVM_OVERRIDE_PRODUCER", "parallel-fallback-test"),
            );
            let archive = t.archive("parallel.a", &members.iter().collect::<Vec<_>>());
            let mut outputs = Vec::new();
            for threads in [1, 4] {
                let threads = format!("--threads={threads}");
                let out = t.link(&[&main, &archive], &[&["--export=result", &threads], link_flags].concat(), BALD);
                assert_eq!(execute(&out, "e.result()"), 42);
                outputs.push(std::fs::read(&out).unwrap());
            }
            assert!(outputs[0] == outputs[1], "{wide} {mode}");
            let out = t.link(&[&main, &archive], &[&["--export=result"], link_flags].concat(), LLD);
            assert_eq!(execute(&out, "e.result()"), 42);
            // Foreign archive members are skipped; a recognized but malformed
            // Wasm object exercises ordered native decoding. A later bitcode
            // decoding error must not overtake the earlier native-member
            // diagnostic from the ordered consumption loop.
            let bad_native = t.path("bad-native.o");
            std::fs::write(&bad_native, b"\0asm\x01\0\0\0").unwrap();
            let bad_bitcode = t.path("bad-bitcode.o");
            std::fs::write(&bad_bitcode, b"BC\xc0\xdeinvalid").unwrap();
            let bad_archive = t.path("parallel-bad.a");
            let _ = std::fs::remove_file(&bad_archive);
            run_ok(
                Command::new("llvm-ar")
                    .arg("rcS")
                    .arg(&bad_archive)
                    .args(&members[..5])
                    .arg(&bad_native)
                    .args(&members[5..])
                    .arg(&bad_bitcode),
            );
            let mut errors = Vec::new();
            for threads in [1, 4] {
                let protected = t.path("protected.wasm");
                std::fs::write(&protected, b"preserve").unwrap();
                let threads = format!("--threads={threads}");
                let result = t.run(BALD, &["--no-entry", p(&main), p(&bad_archive), &threads, "-o", p(&protected)]);
                assert!(!result.ok());
                assert_eq!(std::fs::read(&protected).unwrap(), b"preserve");
                errors.push(result.stderr);
            }
            assert_eq!(errors[0], errors[1]);
            assert!(errors[0].contains("bad-native.o"), "{}", errors[0]);
        }
    }
}
