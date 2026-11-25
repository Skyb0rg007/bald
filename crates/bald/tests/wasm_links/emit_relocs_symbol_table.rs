#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 9): the `--emit-relocs` symbol table
//! of final wasm-ld output, found relinking WASI-style commands and
//! Emscripten-style reactors (crt1 calling `__wasm_call_ctors`, linker
//! symbols named by `--export`, `--export-table`) against the pinned wasm-ld 23.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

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

/// Links `inputs` with the reference wasm-ld and with bald, each into its own
/// `out.wasm`, and returns (reference, bald) module bytes.
fn link_both(dir: &Path, args: &[&str], inputs: &[PathBuf]) -> (Vec<u8>, Vec<u8>) {
    let mut modules = Vec::new();
    for (label, reference) in [("ref", true), ("bald", false)] {
        let out_dir = dir.join(label);
        std::fs::create_dir_all(&out_dir).unwrap();
        let mut command = if reference {
            Command::new(reference_lld_path(Flavor::WasmLd))
        } else {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "0").arg("--wasm");
            command
        };
        let output = command.args(args).args(inputs).arg("-o").arg(out_dir.join("out.wasm")).output().unwrap();
        assert!(output.status.success(), "{label}: {}", String::from_utf8_lossy(&output.stderr));
        modules.push(std::fs::read(out_dir.join("out.wasm")).unwrap());
    }
    let bald = modules.pop().unwrap();
    (modules.pop().unwrap(), bald)
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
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

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 creates its own symbols (`__wasm_call_ctors`, the non-PIC
/// `__stack_pointer`, and with shared memory `__tls_size`/`__wasm_init_tls`)
/// before reading any input, as hidden definitions, and `--emit-relocs` lists
/// each one that is live and used: referenced by an input or named by
/// `--export`. Bald has no symbol record of its own for them; it lists one
/// only by reusing an input's undefined reference. So a WASI-style command
/// (crt1's `_start` calls `__wasm_call_ctors`) that also exports
/// `__stack_pointer` gets no `__stack_pointer` symbol at all, and its
/// `__wasm_call_ctors` keeps the reference's default visibility instead of
/// the definition's `VISIBILITY_HIDDEN`. Post-link tools that read the
/// retained symbol table (`llvm-objdump -t`, relocation-driven rewriters) see
/// a different symbol set, visibility and numbering than wasm-ld writes.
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

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 gives the indirect function table a symbol in `--emit-relocs`
/// output only when an input refers to it (a `call_indirect`, a table-index
/// relocation, or a legacy object's implicit table). `--export-table` alone
/// exports the table without making it a symbol. Bald adds an
/// `__indirect_function_table` symbol whenever the module has a table, so an
/// `--export-table` reactor whose code takes no function addresses gets an
/// extra symbol in its retained symbol table.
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
