#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 5): symbol-order and naming rules
//! repaired in one output kind but not in its neighbours (`--export-table`,
//! `--emit-relocs`, `-r`, PIC data), found linking a WASI-style C/C++ runtime
//! (crt1, a static libc archive) against the pinned wasm-ld 23.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-ar and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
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

/// Archives `members`, in order, into `dir/name`.
fn archive(dir: &Path, name: &str, members: &[PathBuf]) -> PathBuf {
    let path = dir.join(name);
    let output = Command::new("llvm-ar").arg("crs").arg(&path).args(members).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    path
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

/// The payload of the first section with this `id` (and, for custom
/// sections, this name).
fn section(module: &[u8], id: u8, custom: &str) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let section_id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut start = at;
        if section_id == id && (id != 0 || name(module, &mut start) == custom) {
            return module[start..end].to_vec();
        }
        at = end;
    }
    Vec::new()
}

/// The export names, in order.
fn exports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 7, "");
    if payload.is_empty() {
        return Vec::new();
    }
    let mut at = 0;
    let count = leb(&payload, &mut at);
    (0..count)
        .map(|_| {
            let export = name(&payload, &mut at);
            at += 1;
            leb(&payload, &mut at);
            export
        })
        .collect()
}

/// The `linking` section's symbol table, in order: each symbol's name, or
/// `?<kind>` for an undefined symbol without a name, `section` for section
/// symbols.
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
                match kind {
                    0 | 2 | 4 | 5 => {
                        leb(&payload, &mut at);
                        symbols.push(if !undefined || flags & 0x40 != 0 {
                            name(&payload, &mut at)
                        } else {
                            format!("?{kind}")
                        });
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

/// Segment names retained for a subsequent link (linking subsection 5).
fn linking_segment_names(module: &[u8]) -> Vec<String> {
    let payload = section(module, 0, "linking");
    let mut at = 0;
    leb(&payload, &mut at);
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == 5 {
            let count = leb(&payload, &mut at);
            return (0..count)
                .map(|_| {
                    let segment = name(&payload, &mut at);
                    leb(&payload, &mut at);
                    leb(&payload, &mut at);
                    segment
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// The data-segment names (name subsection 9), in index order.
fn data_segment_names(module: &[u8]) -> Vec<String> {
    let payload = section(module, 0, "name");
    let mut at = 0;
    while at < payload.len() {
        let id = payload[at];
        at += 1;
        let size = leb(&payload, &mut at) as usize;
        let end = at + size;
        if id == 9 {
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

/// Severity: wrong-output. Input: compiler-generated.
/// For an object without table symbols (Clang 18 and older) that takes a
/// function's address, wasm-ld 23 adds `__indirect_function_table` to its
/// symbol table while reading that object, and exports follow symbol order:
/// `main.o` (legacy, a function-pointer array) then a crt1 exporting `_start`
/// linked with `--export-table` exports `memory, __indirect_function_table,
/// _start`, and `--export-all` lists the table among `main.o`'s symbols.
/// Bald exports the table after every input symbol (`memory, _start,
/// __indirect_function_table`). The round-3 repair applied this rule only to
/// the `--emit-relocs` symbol table (`emit_relocs_legacy_table_symbol_follows_
/// first_legacy_object`); the export writer still appends the table. JS glue
/// that walks `WebAssembly.Module.exports()` sees a different order. Found
/// linking a C++ shapes program (vtables) with crt1 and `-Wl,--export-table`.
#[test]
fn exported_table_follows_legacy_object_symbols() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile_legacy(
        dir,
        "main",
        "int add(int a, int b) { return a + b; }\n\
         int mul(int a, int b) { return a * b; }\n\
         int (*ops[])(int, int) = {add, mul};\n\
         int run(int i) { return ops[i & 1](3, 4); }\n",
    );
    let crt1 = compile(
        dir,
        "crt1",
        "int run(int);\n\
         __attribute__((export_name(\"_start\"))) void _start(void) { run(1); }\n",
        &["-O1"],
    );
    let inputs = [main, crt1];
    let (reference, bald) = link_both(dir, &["--export-table"], &inputs);
    let expected = exports(&reference);
    assert_eq!(expected, ["memory", "__indirect_function_table", "_start"]);
    assert_eq!(exports(&bald), expected, "--export-table");
    let (reference, bald) = link_both(dir, &["--export-all"], &inputs);
    let expected = exports(&reference);
    let table = expected.iter().position(|e| e == "__indirect_function_table").unwrap();
    let start = expected.iter().position(|e| e == "_start").unwrap();
    assert!(table < start, "{expected:?}");
    assert_eq!(exports(&bald), expected, "--export-all");
}

fn compile_legacy(dir: &Path, name: &str, source: &str) -> PathBuf {
    let mut object = compile(dir, name, source, &["-O1", "-mno-reference-types"]);
    let has_table = |path: &Path| {
        linking_symbols(&std::fs::read(path).unwrap())
            .iter()
            .any(|symbol| symbol == "?5" || symbol == "__indirect_function_table")
    };
    // Recent Clang emits a table symbol even without reference-types when
    // it pads call_indirect's table operand for a table-number relocation.
    if has_table(&object) {
        object = compile(dir, name, source, &["-O1", "-mno-reference-types", "-mno-call-indirect-overlong"]);
    }
    assert!(!has_table(&object), "legacy fixture must have an implicit ABI table");
    object
}

#[test]
fn exported_legacy_table_keeps_archive_replay_position() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile_legacy(
        dir,
        "main",
        "int add(int a) { return a + 1; } int (*op)(int) = add; int run(void) { return op(1); }",
    );
    let crt = compile(
        dir,
        "crt",
        "int run(void); __attribute__((export_name(\"_start\"))) void _start(void) { run(); }",
        &["-O1"],
    );
    let libmain = archive(dir, "libmain.a", std::slice::from_ref(&main));
    let libcrt = archive(dir, "libcrt.a", std::slice::from_ref(&crt));
    for inputs in [[main, libcrt], [libmain, crt]] {
        for flag in ["--export-table", "--export-all"] {
            let (reference, bald) = link_both(dir, &[flag], &inputs);
            assert_eq!(exports(&bald), exports(&reference), "{flag}: {inputs:?}");
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 reads an archive member by member, adding each member's
/// definitions as lazy symbols when the archive is read; a member extracted
/// later keeps those positions, and a member extracted while reading adds its
/// remaining symbols at that point. For `l.a = [s.o (slen), mm.o (grow,
/// mymalloc), pp.o (pp, calls slen)]` and a `_start` calling `mymalloc` and
/// `pp`, the `--emit-relocs` symbol table is `_start mymalloc pp slen grow`.
/// Bald's `--emit-relocs` writer ranks symbols by the object they are first
/// seen in, with archive members in extraction order, giving `... pp grow
/// slen`: the round-4 repair of this rule (`archive_member_extracted_later_
/// keeps_its_symbol_positions`) reached the export order but not this
/// symbol table, so every retained relocation names a different symbol
/// index. Found with `--emit-relocs` on a WASI program against a libc archive
/// (`strlen.o` needed only by `stdio.o`, `malloc.o` needed directly).
#[test]
fn emit_relocs_symbol_table_keeps_archive_read_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let (main, library) = lazy_archive_inputs(dir);
    let (reference, bald) = link_both(dir, &["--emit-relocs"], &[main, library]);
    let expected = linking_symbols(&reference);
    assert_eq!(expected[..5], ["_start", "mymalloc", "pp", "slen", "grow"], "{expected:?}");
    assert_eq!(linking_symbols(&bald), expected);
}

/// Severity: wrong-output. Input: compiler-generated.
/// The same archive-read rule for a relocatable (`-r`) link, which bald
/// writes through the separate `bald-wasm-partial-*` path: wasm-ld 23's
/// symbol table is `_start mymalloc pp slen grow`, bald's `... pp grow slen`,
/// so the symbol indices of the partial object's relocations, init functions
/// and COMDATs differ. Found partially linking a program with its libc
/// archive (`wasm-ld -r main.o crt1.o libc.a`).
#[test]
fn relocatable_symbol_table_keeps_archive_read_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let (main, library) = lazy_archive_inputs(dir);
    let (reference, bald) = link_both(dir, &["-r"], &[main, library]);
    let expected = linking_symbols(&reference);
    assert_eq!(expected[..5], ["_start", "mymalloc", "pp", "slen", "grow"], "{expected:?}");
    assert_eq!(linking_symbols(&bald), expected);
}

/// `m.o` and the archive `[s.o, mm.o, pp.o]` of the archive-order tests.
fn lazy_archive_inputs(dir: &Path) -> (PathBuf, PathBuf) {
    // Keep this freestanding fixture's loop from becoming an external strlen call.
    let s = compile(
        dir,
        "s",
        "int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }\n",
        &["-O1", "-fno-builtin"],
    );
    let mm = compile(
        dir,
        "mm",
        "__attribute__((noinline)) int grow(int a) { return a * 8; }\n\
         int mymalloc(int a) { return grow(a) + 1; }\n",
        &["-O1"],
    );
    let pp = compile(dir, "pp", "int slen(const char *);\nint pp(const char *s) { return slen(s) * 2; }\n", &["-O1"]);
    let main = compile(
        dir,
        "m",
        "int mymalloc(int);\nint pp(const char *);\nvoid _start(void) { mymalloc(1); pp(\"x\"); }\n",
        &["-O1"],
    );
    (main, archive(dir, "l.a", &[s, mm, pp]))
}

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 creates its synthetic symbols (`__wasm_call_ctors`, the
/// non-PIC `__stack_pointer`) before it adds any input file, so in
/// `--emit-relocs` output they head the symbol table whenever an input
/// refers to them: a crt1 calling `__wasm_call_ctors` and `-O0` code using
/// the stack give `__wasm_call_ctors __stack_pointer f g buf _start`. Bald
/// lists them where an input first names them (`f __stack_pointer g buf
/// _start __wasm_call_ctors`), so the symbol indices of every `__stack_pointer`
/// and constructor-call relocation differ. Found with `--emit-relocs` on a
/// WASI command (crt1 `_start` calls `__wasm_call_ctors`).
#[test]
fn emit_relocs_lists_linker_symbols_first() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(
        dir,
        "m",
        "int g(int);\nint buf[4];\n\
         int f(int x) { volatile int a[8]; a[x & 7] = x; return g(a[1]) + buf[x & 3]; }\n\
         extern void __wasm_call_ctors(void);\n\
         void _start(void) { __wasm_call_ctors(); f(3); }\n",
        &["-O0"],
    );
    let other = compile(dir, "g", "int g(int x) { return x + 1; }\n", &["-O0"]);
    let (reference, bald) = link_both(dir, &["--emit-relocs"], &[main, other]);
    let expected = linking_symbols(&reference);
    assert_eq!(expected[..2], ["__wasm_call_ctors", "__stack_pointer"], "{expected:?}");
    assert_eq!(linking_symbols(&bald), expected);
}

/// Severity: wrong-output. Input: compiler-generated.
/// PIC output without shared memory has a single active data segment at
/// `__memory_base`. wasm-ld 23 combines the output segments into one named
/// `.data` only when there is more than one; a module whose only stored data
/// is `.rodata` (string literals; zero-initialized globals are not stored)
/// keeps the name `.rodata`. Bald always names the segment `.data`, in a PIE
/// and in a shared library, so the name section's data-segment names (shown
/// by wasm2wat, browser devtools and memory profilers) differ. Found in a
/// small `-pie` main module and a side module whose initialized data are
/// string literals and whose globals are zero-initialized.
/// A shared module imports memory: without bulk-memory, its BSS must be
/// stored too, so that case combines `.rodata` and `.bss` under `.data`.
#[test]
fn pic_single_data_segment_keeps_its_name() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    for bulk_memory in [false, true] {
        let object = compile(
            dir,
            "pic",
            "int count;\n\
             __attribute__((visibility(\"default\"))) const char *greet(int i) { count++; return i ? \"hello\" : \"world\"; }\n",
            &["-O1", "-fPIC", if bulk_memory { "-mbulk-memory" } else { "-mno-bulk-memory" }],
        );
        for args in [&["-pie", "--no-entry", "--export=greet"][..], &["--shared"][..]] {
            let (reference, bald) = link_both(dir, args, std::slice::from_ref(&object));
            let expected = data_segment_names(&reference);
            let name = if !bulk_memory && args == ["--shared"] { ".data" } else { ".rodata" };
            assert_eq!(expected, [name], "{args:?}, bulk-memory={bulk_memory}");
            assert_eq!(data_segment_names(&bald), expected, "{args:?}, bulk-memory={bulk_memory}");
        }
    }
}

/// A sole stored segment keeps its name in retained relocation metadata too;
/// adding initialized writable data still combines the active segments.
#[test]
fn pic_data_segment_names_follow_stored_segments() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    for (label, source, expected_name) in [
        ("readonly", "const char *greet(void) { return \"hello\"; }", ".rodata"),
        ("mixed", "int count = 1; const char *greet(void) { ++count; return \"hello\"; }", ".data"),
    ] {
        let object = compile(dir, label, source, &["-O1", "-fPIC"]);
        for retain in [false, true] {
            let mut args = vec!["-pie", "--no-entry", "--export=greet"];
            if retain {
                args.push("--emit-relocs");
            }
            let (reference, bald) = link_both(dir, &args, std::slice::from_ref(&object));
            let expected = data_segment_names(&reference);
            assert_eq!(expected, [expected_name], "{label}, {args:?}");
            assert_eq!(data_segment_names(&bald), expected, "{label}, {args:?}");
            if retain {
                assert_eq!(linking_segment_names(&reference), expected, "{label}, {args:?}");
                assert_eq!(linking_segment_names(&bald), expected, "{label}, {args:?}");
            }
        }
    }
}
