#![cfg(target_os = "linux")]
use crate::support::{leb, link_both, name, setup};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Compiles C `source` for wasm32 at `-O2` into `dir/name.o`.
fn compile(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O2", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// The payload of the custom section called `custom`.
fn custom_section(module: &[u8], custom: &str) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        if id == 0 {
            let mut inner = at;
            if name(module, &mut inner) == custom {
                return module[inner..end].to_vec();
            }
        }
        at = end;
    }
    panic!("no {custom} section");
}

/// The `linking` section's symbol table, in order, as `kind flags name`
/// (`?` for an unnamed import, `section` for a section symbol).
fn linking_symbols(module: &[u8]) -> Vec<String> {
    let payload = custom_section(module, "linking");
    let mut at = 0;
    leb(&payload, &mut at);
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == 8 {
            let count = leb(&payload, &mut at);
            let mut symbols = Vec::new();
            for _ in 0..count {
                let kind = payload[at];
                at += 1;
                let flags = leb(&payload, &mut at);
                let undefined = flags & 0x10 != 0;
                let label = match kind {
                    0 | 2 | 4 | 5 => {
                        leb(&payload, &mut at);
                        if !undefined || flags & 0x40 != 0 { name(&payload, &mut at) } else { "?".to_owned() }
                    }
                    1 => {
                        let label = name(&payload, &mut at);
                        if !undefined {
                            for _ in 0..3 {
                                leb(&payload, &mut at);
                            }
                        }
                        label
                    }
                    3 => {
                        leb(&payload, &mut at);
                        "section".to_owned()
                    }
                    _ => panic!("unexpected symbol kind {kind}"),
                };
                symbols.push(format!("{kind} {flags:#x} {label}"));
            }
            return symbols;
        }
        at = end;
    }
    Vec::new()
}

/// wasm-ld 23 creates its own symbols (`__wasm_call_ctors`, the non-PIC
/// `__stack_pointer`, and with shared memory `__tls_size`/`__wasm_init_tls`)
/// before reading any input, as hidden definitions, and `--emit-relocs` lists
/// each one that is live and used: referenced by an input or named by
/// `--export`.
#[test]
fn emit_relocs_lists_linker_symbols_as_hidden_definitions() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let crt1 = compile(
        dir,
        "crt1",
        "void __wasm_call_ctors(void);\nint get(void);\n\
         void _start(void) { __wasm_call_ctors(); get(); }\n",
    );
    let lib = compile(
        dir,
        "lib",
        "int counter;\n\
         __attribute__((constructor)) static void init(void) { counter = 5; }\n\
         int get(void) { return counter; }\n",
    );
    let (reference, bald) = link_both(dir, &["--emit-relocs", "--export=__stack_pointer"], &[crt1, lib]);
    let expected = linking_symbols(&reference);
    assert_eq!(expected[..2], ["0 0x4 __wasm_call_ctors", "2 0x0 __stack_pointer"], "{expected:?}");
    assert_eq!(linking_symbols(&bald), expected);
}

/// wasm-ld 23 gives the indirect function table a symbol in `--emit-relocs`
/// output only when an input refers to it (a `call_indirect`, a table-index
/// relocation, or a legacy object's implicit table). `--export-table` alone
/// exports the table without making it a symbol.
#[test]
fn emit_relocs_export_table_alone_adds_no_table_symbol() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let lib = compile(dir, "lib", "int add(int a, int b) { return a + b; }\n");
    let (reference, bald) = link_both(dir, &["--emit-relocs", "--no-entry", "--export=add", "--export-table"], &[lib]);
    let expected = linking_symbols(&reference);
    assert_eq!(expected, ["0 0x4 add"]);
    assert_eq!(linking_symbols(&bald), expected);
}

/// ABI definitions must also exist when their only use is an output export.
/// Shared-memory TLS helpers have the same pre-input ordering as constructors.
#[test]
fn emit_relocs_export_only_abi_definitions_follow_reference() {
    let Some(temp) = setup() else { return };
    for (index, options) in [
        vec!["--export=__wasm_call_ctors", "--export=__stack_pointer"],
        vec![
            "--shared-memory",
            "--no-check-features",
            "--export=__tls_size",
            "--export=__tls_align",
            "--export=__wasm_init_tls",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let dir = temp.path().join(index.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let lib = compile(&dir, "lib", "int add(int a, int b) { return a + b; }\n");
        let args = [vec!["--emit-relocs", "--no-entry"], options].concat();
        let (reference, bald) = link_both(&dir, &args, &[lib]);
        assert_eq!(linking_symbols(&bald), linking_symbols(&reference), "{args:?}");
    }
    let dir = temp.path().join("dead-reference");
    std::fs::create_dir_all(&dir).unwrap();
    let lib = compile(
        &dir,
        "lib",
        "void __wasm_call_ctors(void); void unused(void) { __wasm_call_ctors(); }\nint add(int a, int b) { return a + b; }\n",
    );
    let (reference, bald) = link_both(&dir, &["--emit-relocs", "--no-entry", "--export=add"], &[lib]);
    assert_eq!(linking_symbols(&bald), linking_symbols(&reference));
}
