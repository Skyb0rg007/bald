#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 11): Emscripten-style side modules
//! and PIE main modules (`--experimental-pic -shared`/`-pie`), linked with
//! `--emit-relocs` for post-link tools, and PIC objects in static links,
//! compared with the pinned wasm-ld 23 and read back with LLVM's object
//! reader.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-objdump and the reference wasm-ld
/// exist.
fn setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-objdump", "llvm-readobj"] {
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

/// Compiles C `source` into `dir/name.o` with Emscripten's side-module flags
/// (`-fPIC -fvisibility=default`) for `target`.
fn compile_pic(dir: &Path, name: &str, target: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-fPIC", "-fvisibility=default", "-O1", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links `inputs` with the reference wasm-ld or with bald into `out`.
fn link(reference: bool, args: &[&str], inputs: &[PathBuf], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).args(inputs).arg("-o").arg(out).output().unwrap()
}

/// Links with both linkers into `dir/ref.wasm` and `dir/bald.wasm`.
fn link_both(dir: &Path, args: &[&str], inputs: &[PathBuf]) -> (PathBuf, PathBuf) {
    let mut outputs = Vec::new();
    for (label, reference) in [("ref", true), ("bald", false)] {
        let out = dir.join(format!("{label}.wasm"));
        let output = link(reference, args, inputs, &out);
        assert!(output.status.success(), "{label}: {}", String::from_utf8_lossy(&output.stderr));
        outputs.push(out);
    }
    let bald = outputs.pop().unwrap();
    (outputs.pop().unwrap(), bald)
}

/// The retained (`--emit-relocs`) symbol table as llvm-objdump lists it, one
/// `flags name` row per symbol, without addresses.
fn symbol_rows(module: &Path) -> Vec<String> {
    let output = Command::new("llvm-objdump").arg("-t").arg(module).output().unwrap();
    assert!(
        output.status.success(),
        "llvm-objdump -t {}: {}",
        module.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip_while(|line| !line.starts_with("SYMBOL TABLE:"))
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
        .collect()
}

fn names(module: &Path) -> Vec<String> {
    symbol_rows(module).iter().map(|row| row.rsplit(' ').next().unwrap().to_owned()).collect()
}

/// Severity: wrong-output. Input: compiler-generated (an Emscripten-style
/// side module or PIE main module, `clang -fPIC`, linked
/// `--experimental-pic -shared|-pie --emit-relocs`).
/// In PIC output wasm-ld makes `__memory_base` and `__table_base` undefined
/// global symbols (the `env` imports every PIC module has) and lists them in
/// the retained `--emit-relocs` symbol table ahead of the input symbols, in
/// both address widths. Bald imports the two globals but leaves them out of
/// the symbol table, so tools that read the retained metadata (llvm-objdump
/// -t, post-link instrumenters resolving the base globals by symbol) see a
/// different symbol set and numbering from wasm-ld's.
/// Likely crate: bald-wasm-emit (`Final` symbol table: only the `early` ABI
/// definitions and input symbols are listed, not the PIC base imports).
#[test]
fn pic_emit_relocs_lists_memory_and_table_base_imports() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let source = "int value = 1;\nint get(void) { return value; }\n";
    let mut failures = Vec::new();
    for (target, width) in [("wasm32-unknown-emscripten", None), ("wasm64-unknown-emscripten", Some("-mwasm64"))] {
        let object = compile_pic(dir, target, target, source);
        let mut args = width.into_iter().collect::<Vec<_>>();
        args.extend(["--experimental-pic", "-pie", "--no-entry", "--export=get", "--emit-relocs"]);
        let (reference, bald) = link_both(dir, &args, &[object]);
        let expected = names(&reference);
        assert!(
            expected.iter().any(|name| name == "__memory_base") && expected.iter().any(|name| name == "__table_base"),
            "wasm-ld {target}: {expected:?}"
        );
        let actual = names(&bald);
        if expected != actual {
            failures.push(format!("{target}: wasm-ld {expected:?}\n  bald {actual:?}"));
        }
    }
    assert!(failures.is_empty(), "retained symbol tables differ:\n{}", failures.join("\n"));
}

/// Severity: wrong-output. Input: compiler-generated (an Emscripten-style
/// side module, `clang -fPIC`, linked `--experimental-pic -shared
/// --emit-relocs`).
/// A shared library's default entry is `__wasm_call_ctors`, and wasm-ld 23
/// treats the entry like an `--export=` request: the retained symbol table
/// lists `__wasm_call_ctors` (likewise for `--entry=__wasm_call_ctors` in a
/// non-PIC link). The round-10 repair (a6a48cc0a) keeps an unused ABI
/// definition only when `--export`/`--export-if-defined` names it, so bald
/// exports `__wasm_call_ctors` but drops its symbol.
/// Likely crate: bald-wasm-image-sections (`abi_exports` ignores the entry).
#[test]
fn emit_relocs_keeps_entry_wasm_call_ctors_symbol() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let object = compile_pic(dir, "lib", "wasm32-unknown-emscripten", "int add(int a, int b) { return a + b; }\n");
    let mut failures = Vec::new();
    for args in [
        &["--experimental-pic", "-shared", "--emit-relocs"][..],
        &["--entry=__wasm_call_ctors", "--export=add", "--emit-relocs"][..],
    ] {
        let (reference, bald) = link_both(dir, args, std::slice::from_ref(&object));
        let has = |module: &Path| names(module).iter().any(|name| name == "__wasm_call_ctors");
        assert!(has(&reference), "wasm-ld {args:?}: {:?}", names(&reference));
        if !has(&bald) {
            failures.push(format!("{args:?}: bald {:?}", names(&bald)));
        }
    }
    assert!(failures.is_empty(), "__wasm_call_ctors missing from the symbol table:\n{}", failures.join("\n"));
}

/// Severity: wrong-output. Input: compiler-generated (a C function-pointer
/// table, or any C++ vtable, naming a function another module defines, in an
/// Emscripten-style side module linked `--experimental-pic -shared
/// --emit-relocs --unresolved-symbols=import-dynamic`).
/// The data word `&ext` becomes a `GOT.func.ext` import that
/// `__wasm_apply_data_relocs` stores; the module has no function index for
/// `ext`. Bald still retains the input's `R_WASM_TABLE_INDEX_I32 ext`
/// relocation and points it at the `GOT.func` global symbol, which LLVM's
/// object reader rejects ("invalid relocation function index"), so
/// llvm-objdump, llvm-readobj and obj2yaml cannot read the module. (wasm-ld
/// 23 crashes on this input; bald's own suite requires its retained GOT.func
/// references to stay readable, which its code-reference path does.)
/// Likely crate: bald-wasm-emit (retained data relocations of GOT.func
/// function addresses).
#[test]
fn pic_emit_relocs_data_function_address_of_import_stays_readable() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let object = compile_pic(
        dir,
        "table",
        "wasm32-unknown-emscripten",
        "extern void ext(void);\nstatic void local(void) {}\nvoid (*handlers[])(void) = { ext, local };\n",
    );
    let out = dir.join("bald.wasm");
    let output = link(
        false,
        &["--experimental-pic", "-shared", "--emit-relocs", "--unresolved-symbols=import-dynamic"],
        &[object],
        &out,
    );
    assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
    let read = Command::new("llvm-readobj").args(["--relocations", "--symbols"]).arg(&out).output().unwrap();
    assert!(read.status.success(), "llvm-readobj rejects bald's module: {}", String::from_utf8_lossy(&read.stderr));
}

/// Severity: wrong-output. Input: compiler-generated (a `-fPIC` object, as
/// CMake's POSITION_INDEPENDENT_CODE builds, testing an optional weak hook
/// and taking its address, linked into a non-PIC module).
/// wasm-ld replaces the missing weak function with an `undefined_weak:hook`
/// stub and names the internal GOT global that holds its address after that
/// symbol, `GOT.func.internal.undefined_weak:hook`, in the name section.
/// Bald names the stub the same way but its GOT global
/// `GOT.func.internal.hook`, so debuggers and profilers that show global
/// names (Chrome DevTools, wasm-objdump) disagree with wasm-ld's output.
/// Likely crate: bald-wasm-names / bald-wasm-stubs (GOT.func.internal global
/// name of a weak-undefined stub).
#[test]
fn internal_got_func_global_of_weak_stub_is_named_after_the_stub() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let object = compile_pic(
        dir,
        "hook",
        "wasm32-unknown-unknown",
        "__attribute__((weak)) extern int hook(int);\n\
         int run(int x) { return hook ? hook(x) : -1; }\n\
         void *addr(void) { return (void *)hook; }\n",
    );
    let (reference, bald) = link_both(dir, &["--no-entry", "--export=run", "--export=addr"], &[object]);
    let global_names = |module: &Path| -> Vec<String> {
        let bytes = std::fs::read(module).unwrap();
        let mut found = Vec::new();
        for (index, window) in bytes.windows(b"GOT.func.internal.".len()).enumerate() {
            if window == b"GOT.func.internal." {
                let length = usize::from(bytes[index - 1]);
                found.push(String::from_utf8_lossy(&bytes[index..index + length]).into_owned());
            }
        }
        found
    };
    let expected = global_names(&reference);
    assert_eq!(expected, ["GOT.func.internal.undefined_weak:hook"], "wasm-ld names");
    assert_eq!(global_names(&bald), expected, "name-section global names");
}
