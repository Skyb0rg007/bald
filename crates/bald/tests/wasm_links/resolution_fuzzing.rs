#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 14): differential fuzzing of symbol
//! resolution and archive extraction in the wasm-ld personality against the
//! pinned wasm-ld 23 (random objects, archives, `--start-lib`, full/ThinLTO
//! members mixed with native code, weak/hidden definitions, `export_name`,
//! the undefined-symbol policies), run in node.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PRINT: &str = "__attribute__((import_module(\"env\"), import_name(\"print\"))) void print(int);\n";

/// Runs the module and prints, one per line, each `env.print` argument and
/// each call of another imported function (`imp module.name`).
const RUNNER: &str = r#"
const fs = require('fs');
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const out = [];
const imports = {};
for (const imp of WebAssembly.Module.imports(mod)) {
  imports[imp.module] = imports[imp.module] || {};
  if (imp.kind === 'function') {
    imports[imp.module][imp.name] = (...a) => { out.push('imp ' + imp.module + '.' + imp.name); return a.length ? a[0] : 0; };
  }
}
imports.env.print = (x) => { out.push(String(x)); };
const inst = new WebAssembly.Instance(mod, imports);
try { inst.exports._start(); } catch (e) { out.push('trap'); }
console.log(out.join('\n'));
"#;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-ar, node and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar", "node"] {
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

/// Compiles C `source` for wasm32 at -O1 with `flags` into `dir/name.o`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Archives `members` into `dir/name`.
fn archive(dir: &Path, name: &str, members: &[PathBuf]) -> PathBuf {
    let path = dir.join(name);
    let output = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    path
}

/// Runs the reference wasm-ld (`reference`) or bald's wasm-ld personality
/// on `inputs` (paths and options, in order), writing `out`.
fn link(reference: bool, inputs: &[&std::ffi::OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(inputs).arg("-o").arg(out).output().unwrap()
}

/// Links `inputs` with both linkers; returns (reference, bald) modules.
fn link_both(dir: &Path, inputs: &[&std::ffi::OsStr]) -> (PathBuf, PathBuf) {
    let mut modules = Vec::new();
    for (reference, name) in [(true, "ref.wasm"), (false, "bald.wasm")] {
        let out = dir.join(name);
        let output = link(reference, inputs, &out);
        assert!(
            output.status.success(),
            "{} failed: {}",
            if reference { "wasm-ld" } else { "bald" },
            String::from_utf8_lossy(&output.stderr)
        );
        modules.push(out);
    }
    let bald = modules.pop().unwrap();
    (modules.pop().unwrap(), bald)
}

/// What the module prints when `_start` runs in node.
fn run(dir: &Path, module: &Path) -> String {
    let runner = dir.join("run.js");
    std::fs::write(&runner, RUNNER).unwrap();
    let output = Command::new("node").arg(&runner).arg(module).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).trim().replace('\n', " ")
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

/// The export names, in order.
fn exports(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut names = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 7 {
            let count = leb(&bytes, &mut at);
            for _ in 0..count {
                names.push(name(&bytes, &mut at));
                at += 1;
                leb(&bytes, &mut at);
            }
        }
        at = end;
    }
    names
}

/// Severity: wrong-output. Input: compiler-generated (round-14 fuzzer seeds
/// 2, 39, 5009, 5028: a library's weak default with `export_name`,
/// overridden by the program).
///
/// wasm-ld 23 takes a function's `export_name` (the object's
/// `WASM_SYMBOL_EXPORTED` flag and export name) from the definition that
/// wins resolution; a weak definition that loses to another one contributes
/// nothing, so its export name is not exported. With `main.o` defining
/// `int hook(int)` and `lib.o` defining `__attribute__((weak,
/// export_name("lib_hook"))) int hook(int)`, wasm-ld's exports are
/// `memory, _start`. bald also exports `lib_hook`, bound to `main.o`'s
/// `hook`, so the module's export section has an entry the reference does
/// not (a host that probes for `lib_hook` to detect the library's default
/// sees an export that should not exist).
#[test]
fn losing_weak_definition_does_not_export_its_export_name() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let main = compile(
        dir,
        "main",
        &format!(
            "{PRINT}int hook(int x) {{ print(1); return x; }}\nint other(int);\n\
             void _start(void) {{ print(hook(3)); print(other(2)); }}\n"
        ),
        &[],
    );
    let lib = compile(
        dir,
        "lib",
        &format!(
            "{PRINT}__attribute__((weak, export_name(\"lib_hook\"))) int hook(int x) \
             {{ print(101); return x + 101; }}\nint other(int x) {{ return hook(x); }}\n"
        ),
        &[],
    );
    let (reference, bald) = link_both(dir, &[main.as_os_str(), lib.as_os_str()]);
    assert_eq!(exports(&reference), ["memory", "_start"]);
    assert_eq!(exports(&bald), exports(&reference));
}

/// Severity: runtime. Input: compiler-generated (round-14 fuzzer seeds 12,
/// 237, 5023, 5050: a full-LTO program where one file tests an optional host
/// function weakly and another calls it unconditionally).
///
/// wasm-ld 23 merges the binding of every undefined reference from the input
/// symbol tables, bitcode included: one strong reference makes the symbol
/// strongly undefined, whatever the compiled LTO object says (IR linking
/// keeps the first, `extern_weak`, declaration). With `-flto` objects
/// `main.o` (`__attribute__((weak)) int hook(int);` and `print(hook ? 1 :
/// 0)`) and `use.o` (`int hook(int); int probe(void) { return hook(5); }`,
/// called from `main.o`), wasm-ld reports "undefined symbol: hook", and with
/// `--allow-undefined` imports `env.hook` and calls it (`1 imp env.hook`).
/// bald takes the binding from the LTO object: `hook` stays weakly
/// undefined, nothing is imported, the link succeeds even without
/// `--allow-undefined`, and the unconditional call `hook(5)` traps at run
/// time (`0 trap`). The same happens when a native object's weak reference
/// meets a bitcode object's strong reference that LTO removes.
#[test]
fn bitcode_strong_reference_keeps_symbol_strongly_undefined() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let main = compile(
        dir,
        "main",
        &format!(
            "{PRINT}__attribute__((weak)) int hook(int);\nint probe(void);\n\
             void _start(void) {{ print(hook ? 1 : 0); print(probe()); }}\n"
        ),
        &["-flto"],
    );
    let use_hook = compile(dir, "use", "int hook(int);\nint probe(void) { return hook(5); }\n", &["-flto"]);
    let (reference, bald) = link_both(dir, &[main.as_os_str(), use_hook.as_os_str(), "--allow-undefined".as_ref()]);
    assert_eq!(run(dir, &reference), "1 imp env.hook 5");
    assert_eq!(run(dir, &bald), run(dir, &reference));
}

/// Severity: runtime. Input: compiler-generated (round-14 fuzzer seeds 11,
/// 128: `-flto`/`-flto=thin` objects and a static library of `-flto`
/// members, a member extracted by an object listed before a later object).
///
/// wasm-ld 23 adds an archive member to the link when a reference extracts
/// it, so with `use.o lib.a main.o`, where `use.o` calls `f` from
/// `lib.a(def.o)`, the bitcode files reach LTO in the order `def.o,
/// main.o`, and the LTO output, and so `__wasm_call_ctors`, follows it:
/// constructors of the same priority run `def.o`'s first (output `3 1 0`).
/// With native files bald agrees, but with bitcode `def.o` and `main.o` it
/// hands LTO `main.o` before the extracted member, so the constructors run
/// in the other order (`1 3 0`), in full and ThinLTO alike.
#[test]
fn extracted_bitcode_member_precedes_later_bitcode_object() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let use_f = compile(dir, "use", "int f(int);\nint use_f(int x) { return f(x); }\n", &[]);
    let def = compile(
        dir,
        "def",
        &format!(
            "{PRINT}int f(int x) {{ return x + 1; }}\n\
             __attribute__((constructor)) static void init_def(void) {{ print(3); }}\n"
        ),
        &["-flto=thin"],
    );
    let lib = archive(dir, "lib.a", &[def]);
    let main = compile(
        dir,
        "main",
        &format!(
            "{PRINT}__attribute__((constructor)) static void init_main(void) {{ print(1); }}\n\
             void _start(void) {{ print(0); }}\n"
        ),
        &["-flto=thin"],
    );
    let (reference, bald) = link_both(dir, &[use_f.as_os_str(), lib.as_os_str(), main.as_os_str()]);
    assert_eq!(run(dir, &reference), "3 1 0");
    assert_eq!(run(dir, &bald), run(dir, &reference));
}

/// Severity: wrong-output. Input: compiler-generated (round-14 fuzzer, about
/// one shared-library seed in eight, e.g. 21045, 21225, 21419, 31086: a
/// side module whose `export_name` function is weak, or is also referenced
/// weakly by another object).
///
/// wasm-ld 23 exports a function that carries `export_name` under that
/// name only, in shared libraries as everywhere else (an `export_name`
/// replaces the symbol name in the export section). With one `-fPIC`
/// object defining `__attribute__((weak, export_name("api"))) int impl(int)`
/// linked `-shared`, wasm-ld exports `__wasm_call_ctors, api, other`. bald
/// also exports the symbol name `impl`, so the side module offers a global
/// symbol `impl` (seen by `dlsym` and bound by other modules' references)
/// that the reference library does not have. A strong definition is
/// exported correctly unless another object refers to it weakly
/// (`__attribute__((weak)) int impl(int); ... impl ? impl(1) : -1`), which
/// also adds `impl`; executables, `--export-dynamic` and `-pie` agree.
#[test]
fn shared_library_exports_weak_export_name_function_once() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let lib = compile(
        dir,
        "lib",
        "__attribute__((weak, export_name(\"api\"))) int impl(int x) { return x + 1; }\n\
         int other(int x) { return impl(x) * 2; }\n",
        &["-fPIC", "-fvisibility=default"],
    );
    let (reference, bald) = link_both(dir, &["-shared".as_ref(), lib.as_os_str()]);
    assert_eq!(exports(&reference), ["__wasm_call_ctors", "api", "other"]);
    assert_eq!(exports(&bald), exports(&reference));
}

/// Severity: runtime. Input: compiler-generated (C++ `inline` functions in
/// two translation units, one built `-flto`, linked with the static library
/// before the object that needs it; round-14 fuzzer C++ cases and a
/// hand-made matrix over native/full/ThinLTO).
///
/// wasm-ld 23 claims a COMDAT group for the first file that reads it: an
/// object's groups are claimed when the object is read, before the archive
/// members its references extract. So with `lib.a a.o`, where `a.o` calls
/// `ub()` from `lib.a(b.o)` and both define the `inline` function `C`
/// (compiled differently, observable here by what it prints), `a.o`'s copy
/// of `C` is kept and the program prints `1 1 1 2`. bald agrees when every
/// file is native, but as soon as either of them is bitcode (`-flto` or
/// `-flto=thin`, either side) it keeps the extracted member's copy, as if
/// the member had been read first, and prints `2 1 2 2`; `--start-lib b.o
/// --end-lib a.o` behaves the same. Weak (non-COMDAT) definitions are
/// selected correctly in the same layouts.
#[test]
fn object_read_before_extracted_bitcode_member_keeps_its_comdat() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let prefix = "extern \"C\" __attribute__((import_module(\"env\"), import_name(\"print\"))) \
                  void print(int);\n";
    let a = compile(
        dir,
        "a",
        &format!(
            "{prefix}inline __attribute__((noinline)) int C(int x) {{ print(1); return x; }}\n\
             int ua() {{ return C(1); }}\nint ub();\n\
             extern \"C\" void _start() {{ print(ua()); print(ub()); }}\n"
        ),
        &["-x", "c++"],
    );
    let b = compile(
        dir,
        "b",
        &format!(
            "{prefix}inline __attribute__((noinline)) int C(int x) {{ print(2); return x; }}\n\
             int ub() {{ return C(2); }}\n"
        ),
        &["-x", "c++", "-flto"],
    );
    let lib = archive(dir, "lib.a", &[b]);
    let (reference, bald) = link_both(dir, &[lib.as_os_str(), a.as_os_str()]);
    assert_eq!(run(dir, &reference), "1 1 1 2");
    assert_eq!(run(dir, &bald), run(dir, &reference));
}

/// Severity: wrong-output. Input: compiler-generated (round-14 fuzzer seeds
/// 50148, 60334, 60445: a `-fvisibility=default` side module wrapping one
/// of its own `visibility("hidden")` functions).
///
/// wasm-ld 23 keeps a wrapped function's own visibility: with `--wrap=F2`,
/// a hidden `F2` stays local to the module, and only the default-visibility
/// `__wrap_F2` is exported. For one `-fPIC -fvisibility=default` object
/// defining `__attribute__((visibility("hidden"))) int F2(int)`,
/// `__wrap_F2` (calling `__real_F2`) and `run` (calling `F2`), wasm-ld's
/// `-shared --wrap=F2` exports `__wasm_call_ctors, __wrap_F2, run`. bald
/// also exports the hidden `F2`, so the library publishes a symbol its
/// source hid (another module binding `F2` would reach the internal
/// function). `--export-dynamic` executables do the same; a weak hidden
/// `F2` too.
#[test]
fn wrapped_hidden_function_is_not_exported() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let lib = compile(
        dir,
        "lib",
        "__attribute__((noinline, visibility(\"hidden\"))) int F2(int x) { return x + 2; }\n\
         int __real_F2(int);\nint __wrap_F2(int x) { return __real_F2(x) + 1; }\n\
         int run(void) { return F2(1); }\n",
        &["-fPIC", "-fvisibility=default"],
    );
    let (reference, bald) = link_both(dir, &["-shared".as_ref(), "--wrap=F2".as_ref(), lib.as_os_str()]);
    assert_eq!(exports(&reference), ["__wasm_call_ctors", "__wrap_F2", "run"]);
    let mut exported = exports(&bald);
    exported.sort();
    assert_eq!(exported, ["__wasm_call_ctors", "__wrap_F2", "run"]);
}
