#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 4): realistic C/C++ programs (a
//! WASI-style runtime with crt1, a static libc archive, C++ classes, side
//! modules and LTO) whose module structure differs from the pinned wasm-ld 23.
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

/// The payload of the first non-custom section with this `id`.
fn section(module: &[u8], id: u8) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let section_id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        if section_id == id {
            return module[at..at + size].to_vec();
        }
        at += size;
    }
    Vec::new()
}

/// The import section as `module.field` strings, in order.
fn imports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 2);
    if payload.is_empty() {
        return Vec::new();
    }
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

/// The export names, in order.
fn exports(module: &[u8]) -> Vec<String> {
    let payload = section(module, 7);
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

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 registers the signatures named by an input's
/// `R_WASM_TYPE_INDEX_LEB` relocations (its `call_indirect`s) in the order
/// of those relocations, i.e. the order of the first indirect call through
/// each signature, before imports and function signatures. Bald registers an
/// input's used types in the object's own type-index order (where Clang puts
/// the signatures of the functions it defines first), so a C file whose first
/// indirect call uses `void (*)(int)` while a `void (void)` function precedes
/// it gets `() -> ()` as output type 0 and `(i32) -> ()` as type 1, the
/// reverse of wasm-ld's; every `call_indirect`, the function section and
/// the import types then name different type indices. Found in a WASI-style
/// runtime: `exit.c` (atexit list called through `void (*)(void *)`, a
/// `call0` thunk through `void (*)(void)`) linked into every command module.
#[test]
fn type_section_follows_first_type_relocation() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "calls",
        "typedef void (*f1)(int); typedef void (*f0)(void); typedef int (*f2)(int, int);\n\
         f1 a; f0 b; f2 c;\n\
         void g(void) { a(1); }\n\
         int _start(void) { g(); b(); return c(1, 2); }\n",
        &["-O1", "-fno-inline"],
    );
    let (reference, bald) = link_both(dir, &[], &[object]);
    let expected = section(&reference, 1);
    // (i32) -> (), then () -> (): the order of the first indirect calls.
    assert_eq!(expected.get(..7), Some(&[4, 0x60, 1, 0x7f, 0, 0x60, 0][..]), "{expected:02x?}");
    assert_eq!(section(&bald, 1), expected, "type section");
}

/// Severity: wrong-output. Input: compiler-generated.
/// In a shared library, a called function that the library defines but may
/// be preempted (a default-visibility weak definition, such as a C++ inline
/// method or a C weak hook) is imported from `env` like an undefined one.
/// wasm-ld 23 builds the import section in one walk of the symbol table, so
/// those imports keep their symbol order among the undefined ones: for
/// `hook` (weak, defined) called before the undefined `ext` it imports
/// `env.hook` then `env.ext`. Bald imports every undefined function first and
/// appends the preemptible definitions after them (`env.ext, env.hook`), so
/// the function indices of the library and the import order the dynamic
/// loader resolves differ from wasm-ld's. (The GOT import order is a
/// separate list, covered in `audit3_wasm`.) Found in a side module holding
/// C++ classes with inline virtual methods and a C weak event hook.
#[test]
fn shared_library_function_imports_follow_symbol_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "hooks",
        "__attribute__((weak)) void hook(int x) {}\n\
         void ext(int);\n\
         void caller(int x) { hook(x); ext(x); }\n",
        &["-O2", "-fPIC", "-fvisibility=default"],
    );
    let (reference, bald) =
        link_both(dir, &["--experimental-pic", "-shared", "--unresolved-symbols=import-dynamic"], &[object]);
    let expected = imports(&reference);
    let functions: Vec<_> = expected.iter().filter(|i| *i == "env.hook" || *i == "env.ext").collect();
    assert_eq!(functions, ["env.hook", "env.ext"], "{expected:?}");
    assert_eq!(imports(&bald), expected);
}

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 adds a bitcode file's symbols to the symbol table when it reads
/// the file, at its command-line position, and the compiled LTO object then
/// defines those same entries; imports and exports follow that symbol order
/// (docs/compatibility.md promises wasm-ld's "input names in their first-seen
/// order"). Bald orders the LTO object's symbols after those of the native
/// inputs, so with a bitcode `a.o` (exporting `ping`, importing `host.notify`)
/// linked before a native `b.o` (exporting `pong`, importing `wasi.w`),
/// wasm-ld exports `ping, pong` and imports `host.notify, wasi.w`, and Bald
/// exports `pong, ping` and imports `wasi.w, host.notify`. Found linking a
/// `-flto` reactor (`export_name` entry points, `import_module` host calls)
/// against a native libc archive.
#[test]
fn bitcode_symbols_keep_their_command_line_position() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let bitcode = compile(
        dir,
        "a",
        "__attribute__((import_module(\"host\"), import_name(\"notify\"))) void notify(int);\n\
         __attribute__((export_name(\"ping\"))) void ping(int x) { notify(x); }\n",
        &["-O2", "-flto"],
    );
    let native = compile(
        dir,
        "b",
        "__attribute__((import_module(\"wasi\"), import_name(\"w\"))) int w(int);\n\
         __attribute__((export_name(\"pong\"))) int pong(int x) { return w(x); }\n",
        &["-O2"],
    );
    let (reference, bald) = link_both(dir, &["--no-entry"], &[bitcode, native]);
    assert_eq!(exports(&reference), ["memory", "ping", "pong"]);
    assert_eq!(imports(&reference), ["host.notify", "wasi.w"]);
    assert_eq!(exports(&bald), exports(&reference), "exports");
    assert_eq!(imports(&bald), imports(&reference), "imports");
}

/// Severity: wrong-output. Input: compiler-generated.
/// wasm-ld 23 reads an archive member by member and adds each member's
/// defined symbols to the symbol table then (as lazy symbols, extracting the
/// member at once if a symbol is already undefined), so a member extracted
/// later keeps the position its symbols got when the archive was read.
/// Bald places the symbols of a member that was not needed when the archive
/// was read at the point it is finally extracted. For an archive
/// `[b.o (b1, b2), c.o (c1, c2), d.o (d1, d2; calls b1)]` and an input calling
/// `c1` and `d1`, wasm-ld's symbol order, and so the export order of a shared
/// library, is `c1 d1 b1 b2 c2 d2`; Bald's is `c1 d1 c2 b1 b2 d2`.
/// docs/compatibility.md promises wasm-ld's first-seen export order. Found
/// in a side module and an `--export-all` program linked against a libc
/// archive whose `strlen.o` precedes `malloc.o` but is only needed by the
/// later `stdio.o`.
#[test]
fn archive_member_symbols_take_their_position_when_the_archive_is_read() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let flags = ["-O1", "-fPIC", "-fvisibility=default"];
    let b = compile(dir, "b", "int b1(int x) { return x * 7; }\nint b2(int x) { return x * 8; }\n", &flags);
    let c = compile(dir, "c", "int c1(int x) { return x + 1; }\nint c2(int x) { return x - 2; }\n", &flags);
    let d = compile(dir, "d", "int b1(int);\nint d1(int x) { return b1(x); }\nint d2(int x) { return x; }\n", &flags);
    let lib = compile(dir, "lib", "int c1(int); int d1(int);\nint entry(void) { return c1(2) + d1(3); }\n", &flags);
    let members = archive(dir, "libm.a", &[b, c, d]);
    let (reference, bald) = link_both(dir, &["--experimental-pic", "-shared"], &[lib, members]);
    let expected = exports(&reference);
    let functions: Vec<_> = expected.iter().filter(|e| e.len() == 2).collect();
    assert_eq!(functions, ["c1", "d1", "b1", "b2", "c2", "d2"], "{expected:?}");
    assert_eq!(exports(&bald), expected);
}
