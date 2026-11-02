#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 3): index-space and metadata order
//! that differs from the pinned wasm-ld 23.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory and whether the external tools the tests need exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-mc"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles C `source` for wasm32 with `flags` into `dir/name.o`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Assembles wasm32 `source` into `dir/name.o`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let s = dir.join(format!("{name}.s"));
    std::fs::write(&s, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("llvm-mc")
        .args(["-triple=wasm32-unknown-unknown", "-filetype=obj", "-mattr=+reference-types"])
        .arg(&s)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links `objects` with the reference wasm-ld and with bald, each into its own
/// `out.wasm`, and returns (reference, bald) module bytes.
fn link_both(dir: &Path, args: &[&str], objects: &[PathBuf]) -> (Vec<u8>, Vec<u8>) {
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
        let output = command.args(args).args(objects).arg("-o").arg(out_dir.join("out.wasm")).output().unwrap();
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

/// The module's sections as (id, custom name, payload).
fn sections(module: &[u8]) -> Vec<(u8, String, &[u8])> {
    let mut sections = Vec::new();
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut start = at;
        let custom = if id == 0 { name(module, &mut start) } else { String::new() };
        sections.push((id, custom, &module[start..end]));
        at = end;
    }
    sections
}

fn section(module: &[u8], id: u8, custom: &str) -> Vec<u8> {
    sections(module)
        .into_iter()
        .find(|(i, c, _)| *i == id && c == custom)
        .map(|(_, _, payload)| payload.to_vec())
        .unwrap_or_default()
}

/// The names in one `name` subsection (1: functions, 7: globals), in index
/// order.
fn names(module: &[u8], kind: u8) -> Vec<String> {
    let payload = section(module, 0, "name");
    let mut at = 0;
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == kind {
            let count = leb(&payload, &mut at);
            return (0..count)
                .map(|_| {
                    leb(&payload, &mut at);
                    name(&payload, &mut at)
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// The import section as `module.field` strings, in order.
fn imports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 2, "");
    let mut at = 0;
    let count = leb(&payload, &mut at);
    let mut imports = Vec::new();
    for _ in 0..count {
        let module_name = name(&payload, &mut at);
        let field = name(&payload, &mut at);
        let kind = payload[at];
        at += 1;
        match kind {
            0 => {
                leb(&payload, &mut at);
            }
            1 | 2 => {
                if kind == 1 {
                    at += 1;
                }
                let flags = payload[at];
                at += 1;
                leb(&payload, &mut at);
                if flags & 1 != 0 {
                    leb(&payload, &mut at);
                }
            }
            3 => at += 2,
            _ => panic!("unexpected import kind {kind}"),
        }
        imports.push(format!("{module_name}.{field}"));
    }
    imports
}

/// The names in the `linking` section's symbol table, in order (unnamed
/// symbols as an empty string, section symbols as `section`).
fn linking_symbols(module: &[u8]) -> Vec<String> {
    let payload = section(module, 0, "linking");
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
                let explicit_name = flags & 0x40 != 0;
                match kind {
                    0 | 2 | 4 | 5 => {
                        leb(&payload, &mut at);
                        symbols.push(if !undefined || explicit_name { name(&payload, &mut at) } else { String::new() });
                    }
                    1 => {
                        symbols.push(name(&payload, &mut at));
                        if !undefined {
                            for _ in 0..3 {
                                leb(&payload, &mut at);
                            }
                        }
                    }
                    3 => {
                        leb(&payload, &mut at);
                        symbols.push("section".to_owned());
                    }
                    _ => panic!("unexpected symbol kind {kind}"),
                }
            }
            return symbols;
        }
        at = end;
    }
    Vec::new()
}

/// Severity: wrong-output.
/// wasm-ld 23 numbers the functions it synthesizes (`__wasm_call_ctors`,
/// `__wasm_init_memory`, `__wasm_apply_data_relocs`, the trap stubs of weak
/// and ignored undefined functions) before every input function: its
/// `Writer::assignIndexes` adds `ctx.syntheticFunctions` first. This holds
/// in executables, shared-memory output, PIE and shared libraries, with and
/// without garbage collection. Bald gives them indices after the last input
/// function (`bald-wasm-memory-values` puts the stubs and `ctors_id` after
/// `memory.functions`, and `bald-wasm-image-layout` numbers the rest from
/// there), so every input function's index, and with it the export, element,
/// start and name sections, the code order and the code offsets in DWARF,
/// differ from wasm-ld's in any output with a constructor dispatcher or
/// another linker function (every `--no-gc-sections` link). Only command
/// export wrappers come last in wasm-ld too. Bald's own type ordering
/// (`bald-wasm-used-types`) already assumes wasm-ld's order.
#[test]
fn linker_functions_are_numbered_before_input_functions() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "init",
        "int counter;\n\
         int data[4] = {1, 2, 3, 4};\n\
         __attribute__((constructor)) static void init(void) { counter = 7; }\n\
         extern void maybe(void) __attribute__((weak));\n\
         int run(void) { if (maybe) maybe(); return counter + data[2]; }\n",
        &["-O1", "-matomics", "-mbulk-memory"],
    );
    let (reference, bald) =
        link_both(dir, &["--no-entry", "--export=run", "--shared-memory", "--max-memory=131072"], &[object]);
    let expected = names(&reference, 1);
    let position = |name: &str| expected.iter().position(|n| n == name).unwrap();
    assert!(position("undefined_weak:maybe") < position("run"), "{expected:?}");
    assert!(position("__wasm_init_memory") < position("run"), "{expected:?}");
    assert_eq!(names(&bald, 1), expected);
}

/// Severity: wrong-output.
/// When a function is called with a signature other than its definition's,
/// wasm-ld 23 sends the mismatched callers to a `signature_mismatch:NAME`
/// trap stub, a synthetic function numbered before the input functions (as
/// all of `ctx.syntheticFunctions`), so its type is registered first too.
/// Bald numbers the stub among the input functions, after the functions of
/// the object that made the mismatched call, so the function indices (exports,
/// names, code order) and the type section order differ from wasm-ld's.
/// Separate from the constructor/init functions above: the stub is placed by
/// the object's own function list, not after it.
#[test]
fn signature_mismatch_stubs_are_numbered_before_input_functions() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let caller = assemble(
        dir,
        "caller",
        ".functype target (i32) -> (i32)\n\
         .globl caller1\n\
         caller1:\n\
         \x20 .functype caller1 () -> (i32)\n\
         \x20 i32.const 1\n\
         \x20 call target\n\
         \x20 end_function\n",
    );
    let definition = assemble(
        dir,
        "definition",
        ".globl target\n\
         target:\n\
         \x20 .functype target (i64, i64) -> (i64)\n\
         \x20 local.get 0\n\
         \x20 end_function\n\
         .globl caller2\n\
         caller2:\n\
         \x20 .functype caller2 () -> (i64)\n\
         \x20 i64.const 1\n\
         \x20 i64.const 2\n\
         \x20 call target\n\
         \x20 end_function\n",
    );
    let (reference, bald) =
        link_both(dir, &["--no-entry", "--export=caller1", "--export=caller2"], &[caller, definition]);
    let expected = names(&reference, 1);
    assert_eq!(expected.first().map(String::as_str), Some("signature_mismatch:target"), "{expected:?}");
    assert_eq!(names(&bald, 1), expected);
    assert_eq!(section(&bald, 1, ""), section(&reference, 1, ""), "type section");
}

/// Severity: wrong-output.
/// wasm-ld 23 orders a shared library's `GOT.mem`/`GOT.func` imports by the
/// first relocation that needs each entry, scanning each input's functions
/// and then its data (`scanRelocations` calls `ImportSection::addGOTEntry`).
/// Bald adds the GOT imports of undefined data symbols first, while
/// resolving symbols, and then the rest (defined preemptible symbols and
/// functions) sorted by object and symbol index (a `BTreeSet`), so the GOT
/// global indices, and the import order the dynamic loader sees, differ:
/// for `da` (defined), `ea` (undefined), `db`, `eb` referenced in that order
/// wasm-ld imports `GOT.mem.da, ea, db, eb` and Bald `ea, eb, da, db`.
/// (`bald-wasm-imports`, imports.rs.)
#[test]
fn shared_library_got_imports_follow_first_reference() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "got",
        "extern int ea, eb;\n\
         int da = 1, db = 2;\n\
         int f1(void) { return da; }\n\
         int f2(void) { return ea; }\n\
         int f3(void) { return db; }\n\
         int f4(void) { return eb; }\n",
        &["-O1", "-fPIC", "-fvisibility=default"],
    );
    let (reference, bald) =
        link_both(dir, &["--experimental-pic", "--shared", "--unresolved-symbols=import-dynamic"], &[object]);
    let got = |module: &[u8]| -> Vec<String> {
        imports(module).into_iter().filter(|import| import.starts_with("GOT.")).collect()
    };
    let expected = got(&reference);
    assert_eq!(expected, ["GOT.mem.da", "GOT.mem.ea", "GOT.mem.db", "GOT.mem.eb"]);
    assert_eq!(got(&bald), expected);
}

/// Severity: wrong-output.
/// In PIC output (shared libraries and PIE) wasm-ld 23 imports
/// `env.__stack_pointer` before `env.__memory_base` and `env.__table_base`:
/// they are undefined synthetic symbols created in that order, and imports
/// follow symbol-table order. Bald pushes the two bases first and the stack
/// pointer after them (`bald-wasm-imports`, the fixed list in imports.rs), so
/// whenever code uses the stack pointer the three global indices, and the
/// import order a loader sees, differ from wasm-ld's.
#[test]
fn pic_stack_pointer_import_precedes_memory_and_table_bases() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "stack",
        "void use(int *);\n\
         int stacky(void) { int local[4] = {0}; use(local); return local[1]; }\n\
         static int values[3] = {1, 2, 3};\n\
         int *address(void) { return &values[1]; }\n",
        &["-O1", "-fPIC", "-fvisibility=default"],
    );
    let (reference, bald) =
        link_both(dir, &["--experimental-pic", "--shared", "--unresolved-symbols=import-dynamic"], &[object]);
    let env = |module: &[u8]| -> Vec<String> {
        imports(module).into_iter().filter(|import| import.starts_with("env.__")).collect()
    };
    let expected = env(&reference);
    assert_eq!(expected, ["env.__stack_pointer", "env.__memory_base", "env.__table_base"]);
    assert_eq!(env(&bald), expected);
}

/// Severity: wrong-output.
/// wasm-ld 23 defines its synthetic globals in creation order:
/// `__stack_pointer`, then (with shared memory) `__tls_base`, `__tls_size`,
/// `__tls_align`, then the optional ones (`__memory_base`, `__table_base`,
/// and without shared memory `__tls_base`). Bald numbers them in the order
/// the inputs' symbols first name them, so an object whose code reads a
/// thread-local before it touches the stack pointer gets `__tls_base` as
/// global 0 and `__stack_pointer` as global 1; every `global.get`/`set` of
/// them and the name section differ from wasm-ld's (with and without shared
/// memory).
#[test]
fn synthetic_globals_follow_wasm_ld_creation_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "tls",
        "_Thread_local int value = 3;\n\
         void use(int *);\n\
         int reader(void) { return value; }\n\
         int stacky(void) { int local[4] = {0}; use(local); return local[1]; }\n",
        &["-O1", "-matomics", "-mbulk-memory"],
    );
    let (reference, bald) =
        link_both(dir, &["--no-entry", "--export=reader", "--export=stacky", "--allow-undefined"], &[object]);
    let expected = names(&reference, 7);
    assert_eq!(expected, ["__stack_pointer", "__tls_base"]);
    assert_eq!(names(&bald, 7), expected);
}

/// Severity: wrong-output.
/// When the inputs use explicit table symbols (no MVP object pins the
/// function table to index 0), wasm-ld 23 numbers the tables the inputs
/// define first and the linker's `__indirect_function_table` after them
/// (`ctx.syntheticTables` follow the input tables in `assignIndexes`). Bald
/// always makes the function table table 0, so an object that defines an
/// `externref` table gets it as table 1: `table.get`/`call_indirect`
/// immediates, the element segment's table index and `--export-table`'s
/// export differ from wasm-ld's.
#[test]
fn input_tables_precede_the_indirect_function_table() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = assemble(
        dir,
        "tables",
        ".tabletype mytab, externref\n\
         .globl mytab\n\
         mytab:\n\
         .globl fn\n\
         fn:\n\
         \x20 .functype fn () -> ()\n\
         \x20 end_function\n\
         .globl _start\n\
         _start:\n\
         \x20 .functype _start () -> (i32)\n\
         \x20 i32.const fn\n\
         \x20 i32.const 0\n\
         \x20 table.get mytab\n\
         \x20 drop\n\
         \x20 end_function\n",
    );
    let (reference, bald) = link_both(dir, &["--export-table"], &[object]);
    let expected = section(&reference, 4, "");
    // Two tables: externref (0x6f) first, then funcref (0x70).
    assert_eq!(expected.get(..2), Some(&[2, 0x6f][..]), "{expected:02x?}");
    assert_eq!(section(&bald, 4, ""), expected, "table section");
}

/// Severity: wrong-output.
/// wasm-ld 23 registers output types in this order: the types each input's
/// `call_indirect`s name, imports, then the functions' signatures in index
/// order. Command export wrappers (`run.command_export`) are added after the
/// input functions, so their (shared) signature is registered there. Bald's
/// type ordering (`bald-wasm-used-types::retain`) registers the wrappers'
/// types together with the linker functions before any input function, so
/// an exported function whose signature is otherwise first used after
/// another input signature moves ahead of it: type indices in the function
/// section, the wrappers and every `call_indirect` differ from wasm-ld's.
#[test]
fn command_export_wrapper_types_follow_input_function_types() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = assemble(
        dir,
        "wrapper",
        ".section .text.ctor,\"\",@\n\
         ctor:\n\
         \x20 .functype ctor () -> ()\n\
         \x20 end_function\n\
         .section .text.helper,\"\",@\n\
         .globl helper\n\
         helper:\n\
         \x20 .functype helper (i32, i32) -> (i32)\n\
         \x20 local.get 0\n\
         \x20 end_function\n\
         .section .text.run,\"\",@\n\
         .globl run\n\
         .export_name run, run\n\
         run:\n\
         \x20 .functype run () -> (i64)\n\
         \x20 i32.const 1\n\
         \x20 i32.const 2\n\
         \x20 call helper\n\
         \x20 i64.extend_i32_u\n\
         \x20 end_function\n\
         .section .init_array,\"\",@\n\
         .p2align 2\n\
         .int32 ctor\n",
    );
    let (reference, bald) = link_both(dir, &["--no-entry"], &[object]);
    assert!(names(&reference, 1).iter().any(|n| n == "run.command_export"));
    // () -> (), (i32, i32) -> i32, () -> i64.
    let expected = section(&reference, 1, "");
    assert_eq!(expected, [3, 0x60, 0, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7e]);
    assert_eq!(section(&bald, 1, ""), expected, "type section");
}

/// Severity: wrong-output.
/// For an object without table symbols (Clang 18 and older) that takes a
/// function's address, wasm-ld 23 adds `__indirect_function_table` to its
/// symbol table while reading that object, so in `--emit-relocs` output the
/// table symbol follows that object's symbols and precedes those of later
/// inputs. Bald appends it after every input symbol, so the symbol indices in
/// the retained `reloc.*` sections differ from wasm-ld's.
#[test]
fn emit_relocs_legacy_table_symbol_follows_first_legacy_object() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let first = compile(
        dir,
        "first",
        "extern int ext(int);\n\
         int gv = 3; static int sv = 4;\n\
         static int helper(int a) { return a * sv; }\n\
         int (*fp)(int) = helper;\n\
         int e1(int a) { return ext(a) + helper(a) + gv; }\n\
         void _start(void) { e1(1); }\n",
        &["-O0"],
    );
    let second = compile(dir, "second", "int gv2 = 8;\nint ext(int a) { return a + gv2; }\n", &["-O0"]);
    let (reference, bald) = link_both(dir, &["--emit-relocs"], &[first, second]);
    let expected = linking_symbols(&reference);
    let table = expected.iter().position(|s| s == "__indirect_function_table").unwrap();
    let gv2 = expected.iter().position(|s| s == "gv2").unwrap();
    assert!(table < gv2, "{expected:?}");
    assert_eq!(linking_symbols(&bald), expected);
}

/// Severity: wrong-output.
/// wasm-ld 23 writes a relocatable (`-r`) output's symbol table as it does
/// for `--emit-relocs`: the global symbols in symbol-table order (the order
/// the inputs first name them, defined or not), then every input's local
/// symbols. Bald's partial output keeps each input's symbols in that input's
/// own order, locals interleaved, so the symbol indices of every retained
/// relocation and of `.init_array`/COMDAT entries differ from wasm-ld's. (The
/// `--emit-relocs` writer already lists locals last; this is the separate
/// `bald-wasm-partial-*` path.)
#[test]
fn relocatable_symbol_table_lists_globals_then_locals() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let first = compile(
        dir,
        "first",
        "extern int ext(void);\n\
         static int helper(void) { return 2; }\n\
         int first(void) { return helper() + ext(); }\n",
        &["-O0"],
    );
    let second = compile(
        dir,
        "second",
        "static int local_two(void) { return 3; }\n\
         int ext(void) { return local_two(); }\n",
        &["-O0"],
    );
    let (reference, bald) = link_both(dir, &["-r"], &[first, second]);
    let named = |module: &[u8]| -> Vec<String> {
        linking_symbols(module)
            .into_iter()
            .filter(|s| !s.is_empty() && s != "section" && s != "__indirect_function_table")
            .collect()
    };
    let expected = named(&reference);
    assert_eq!(expected.iter().rev().take(2).collect::<Vec<_>>(), ["local_two", "helper"], "{expected:?}");
    assert_eq!(named(&bald), expected);
}

/// Synthetic traps retain creation order when signature recovery and weak
/// references coexist with the always-retained no-GC constructor dispatcher.
#[test]
fn constructor_signature_and_weak_stubs_share_synthetic_creation_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let caller = assemble(
        dir,
        "mixed-caller",
        ".functype target (i32) -> (i32)\n.functype maybe () -> ()\n.weak maybe\n.globl caller\ncaller:\n .functype caller () -> (i32)\n call maybe\n i32.const 1\n call target\n end_function\n",
    );
    let target = assemble(
        dir,
        "mixed-target",
        ".globl target\ntarget:\n .functype target (i64, i64) -> (i64)\n local.get 0\n end_function\n",
    );
    for extra in [vec![], vec!["--compress-relocations", "--strip-debug"]] {
        let mut flags = vec!["--no-entry", "--export=caller", "--no-gc-sections"];
        flags.extend(extra);
        let (reference, bald) = link_both(dir, &flags, &[caller.clone(), target.clone()]);
        assert_eq!(names(&bald, 1), names(&reference, 1));
        assert_eq!(section(&bald, 1, ""), section(&reference, 1, ""), "type section");
    }
}
