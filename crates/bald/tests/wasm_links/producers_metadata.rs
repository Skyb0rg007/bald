#![cfg(target_os = "linux")]
//! WebAssembly audit regressions: output metadata that differs from wasm-ld.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Assembles a module defining `name` whose `producers` section lists one
/// language and one `processed-by` tool, both with the given versions.
fn assemble_with_producers(dir: &Path, name: &str, language: &str, tool: &str, version: &str) {
    let source = format!(
        ".section .text.{name},\"\",@\n\
         .globl {name}\n\
         .export_name {name}, {name}\n\
         {name}:\n\
         \x20 .functype {name} () -> (i32)\n\
         \x20 i32.const 1\n\
         \x20 end_function\n\
         .section .custom_section.producers,\"\",@\n\
         .int8 2\n\
         .int8 8\n\
         .ascii \"language\"\n\
         .int8 1\n\
         .int8 {}\n\
         .ascii \"{language}\"\n\
         .int8 0\n\
         .int8 12\n\
         .ascii \"processed-by\"\n\
         .int8 1\n\
         .int8 {}\n\
         .ascii \"{tool}\"\n\
         .int8 {}\n\
         .ascii \"{version}\"\n",
        language.len(),
        tool.len(),
        version.len(),
    );
    let assembly = dir.join(format!("{name}.s"));
    std::fs::write(&assembly, source).unwrap();
    let output = Command::new("llvm-mc")
        .args(["-triple=wasm32-unknown-unknown", "-filetype=obj"])
        .arg(&assembly)
        .arg("-o")
        .arg(dir.join(format!("{name}.o")))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

fn read_leb(bytes: &[u8], at: &mut usize) -> usize {
    let mut value = 0usize;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn read_name(bytes: &[u8], at: &mut usize) -> String {
    let len = read_leb(bytes, at);
    let name = String::from_utf8(bytes[*at..*at + len].to_vec()).unwrap();
    *at += len;
    name
}

/// The `producers` section as (field, [tool names in order]).
fn producers(module: &[u8]) -> Vec<(String, Vec<(String, String)>)> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let len = read_leb(module, &mut at);
        let end = at + len;
        if id == 0 {
            let mut p = at;
            if read_name(module, &mut p) == "producers" {
                let mut fields = Vec::new();
                for _ in 0..read_leb(module, &mut p) {
                    let field = read_name(module, &mut p);
                    let mut tools = Vec::new();
                    for _ in 0..read_leb(module, &mut p) {
                        let tool = read_name(module, &mut p);
                        tools.push((tool, read_name(module, &mut p)));
                    }
                    fields.push((field, tools));
                }
                return fields;
            }
        }
        at = end;
    }
    panic!("output has no producers section");
}

/// wasm-ld (LLD 18 through 23) merges the `producers` metadata of its inputs
/// in input order: each field's values keep the order in which the linked
/// objects first name them (LLD's `ProducersSection::addInfo` appends unseen
/// values). Bald collects them in a `BTreeMap` and writes them sorted by
/// name, so a Rust object linked before a C object is recorded as
/// `language: C11, Rust` and `processed-by: clang, rustc`, where wasm-ld
/// writes `Rust, C11` and `rustc, clang`. The output metadata (and so the
/// module bytes) then differ from wasm-ld's for any link whose inputs name
/// tools or languages out of alphabetical order.
#[test]
fn producers_metadata_keeps_input_order() {
    if !tool_available("llvm-mc") {
        eprintln!("skipping: llvm-mc not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    assemble_with_producers(dir, "first", "Rust", "rustc", "1.99.0");
    assemble_with_producers(dir, "second", "C11", "clang", "18.1");
    assemble_with_producers(dir, "third", "Rust", "rustc", "2.0");
    for (inputs, values) in [
        (["first.o", "second.o", "third.o"], [("Rust", "rustc", "1.99.0"), ("C11", "clang", "18.1")]),
        (["second.o", "third.o", "first.o"], [("C11", "clang", "18.1"), ("Rust", "rustc", "2.0")]),
    ] {
        let output = Command::new(bald_executable())
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .args(["--wasm", "--no-entry", "-o", "out.wasm"])
            .args(inputs)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let module = std::fs::read(dir.join("out.wasm")).unwrap();
        let expected = vec![
            (
                "language".to_owned(),
                values.iter().map(|(language, _, _)| (language.to_string(), String::new())).collect(),
            ),
            (
                "processed-by".to_owned(),
                values.iter().map(|(_, tool, version)| (tool.to_string(), version.to_string())).collect(),
            ),
        ];
        assert_eq!(producers(&module), expected);
    }
}
