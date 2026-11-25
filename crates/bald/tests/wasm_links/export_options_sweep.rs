#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (audit 39, wasm-ld option sweep): linker
//! symbols that `--export`, `--export-if-defined`, `--export-table` and
//! `--export-all` reach, compared with the pinned LLD 23 wasm-ld.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// A scratch directory, when clang and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
    if !Command::new("clang").arg("--version").output().is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: clang not available");
        return None;
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

/// Compiles C `source` for wasm32 at -O1 into `dir/name.o`.
fn compile(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Runs the reference wasm-ld or bald with `args` writing `out`.
fn run(reference: bool, args: &[&OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).arg("-o").arg(out).output().unwrap()
}

/// Links `inputs` with `options` using both linkers and returns the modules.
fn link_both(dir: &Path, options: &[&str], inputs: &[&Path]) -> (Vec<u8>, Vec<u8>) {
    let mut args: Vec<&OsStr> = options.iter().map(OsStr::new).collect();
    args.extend(inputs.iter().map(|input| input.as_os_str()));
    let mut modules = Vec::new();
    for (reference, name) in [(true, "ref"), (false, "bald")] {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        let out = dir.join(name).join("out.wasm");
        let output = run(reference, &args, &out);
        assert!(
            output.status.success(),
            "{name} failed ({:?}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        modules.push(std::fs::read(&out).unwrap());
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

fn wasm_name(bytes: &[u8], at: &mut usize) -> String {
    let len = leb(bytes, at) as usize;
    let name = String::from_utf8_lossy(&bytes[*at..*at + len]).into_owned();
    *at += len;
    name
}

/// Export names in export-section order (what `WebAssembly.Module.exports`
/// reports).
fn exports(module: &[u8]) -> Vec<String> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        if id == 7 {
            let payload = &module[at..at + size];
            let mut p = 0;
            let count = leb(payload, &mut p);
            let mut names = Vec::new();
            for _ in 0..count {
                names.push(wasm_name(payload, &mut p));
                p += 1;
                leb(payload, &mut p);
            }
            return names;
        }
        at += size;
    }
    Vec::new()
}

/// Severity: crash. Input: compiler-generated.
///
/// wasm-ld 23 defines `__start_<sec>`/`__stop_<sec>` only for output data
/// segments with a C-identifier name, so `--export-if-defined=__start_em_asm`
/// is silently dropped when the `em_asm` section's only object was garbage
/// collected. Bald adds the bounds for every input section name before
/// garbage collection, and when the section is gone it panics computing the
/// symbol's address (`unknown linker-defined symbol` in
/// bald-wasm-memory-values). Emscripten passes
/// `--export-if-defined=__start_em_asm --export-if-defined=__stop_em_asm` (and
/// the same for `em_js` and `em_lib_deps`) on every link, so any program that
/// links an object whose `EM_ASM` string sits in an unused function crashes
/// bald. Found by the round-39 wasm-ld option fuzzer.
#[test]
fn export_if_defined_bounds_of_a_collected_section_are_dropped() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let main = compile(dir, "main", "int go(void) { return 1; }\n");
    let em = compile(
        dir,
        "em",
        "__attribute__((section(\"em_asm\"), aligned(1)))\n\
         static const char code0[] = \"{ console.log('hi'); }\";\n\
         int maybe_used(void) { return (int)(__SIZE_TYPE__)code0; }\n",
    );
    let (reference, bald) = link_both(
        dir,
        &["--no-entry", "--export=go", "--export-if-defined=__start_em_asm", "--export-if-defined=__stop_em_asm"],
        &[&main, &em],
    );
    let expected = exports(&reference);
    assert_eq!(expected, ["memory", "go"]);
    assert_eq!(exports(&bald), expected);
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// wasm-ld 23 makes the section bounds in output segment order, `__start_`
/// then `__stop_` for each segment (`Writer::addStartStopSymbols`), and
/// exports follow symbol-table order. For segments `zz_sec`, `mm_sec`,
/// `aa_sec` (in that input order), `--export-all` ends with `__start_zz_sec,
/// __stop_zz_sec, __start_mm_sec, ...`, and explicit `--export`s of the bounds
/// keep that order too. Bald sorts the bounds by name, all `__start_`s before
/// all `__stop_`s (`__start_aa_sec, __start_mm_sec, __start_zz_sec,
/// __stop_aa_sec, ...`), so the export section and the global indices differ
/// from wasm-ld's; JS glue walking `WebAssembly.Module.exports()` sees another
/// order (an Emscripten `MAIN_MODULE` links with `--export-all`).
#[test]
fn section_bound_exports_follow_segment_order() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(
        dir,
        "sections",
        "__attribute__((section(\"zz_sec\"), used)) int z1 = 1;\n\
         __attribute__((section(\"mm_sec\"), used)) int m1 = 2;\n\
         __attribute__((section(\"aa_sec\"), used)) int a1 = 3;\n\
         int go(void) { return z1 + m1 + a1; }\n",
    );
    let bounds = |names: Vec<String>| -> Vec<String> {
        names.into_iter().filter(|name| name.starts_with("__start_") || name.starts_with("__stop_")).collect()
    };
    let (reference, bald) = link_both(dir, &["--no-entry", "--export-all"], &[&object]);
    let expected = bounds(exports(&reference));
    assert_eq!(
        expected,
        ["__start_zz_sec", "__stop_zz_sec", "__start_mm_sec", "__stop_mm_sec", "__start_aa_sec", "__stop_aa_sec"]
    );
    assert_eq!(bounds(exports(&bald)), expected, "--export-all");
    let (reference, bald) = link_both(
        dir,
        &["--no-entry", "--export=__start_aa_sec", "--export=__stop_zz_sec", "--export=__start_zz_sec"],
        &[&object],
    );
    let expected = exports(&reference);
    assert_eq!(expected, ["memory", "__start_zz_sec", "__stop_zz_sec", "__start_aa_sec"]);
    assert_eq!(exports(&bald), expected, "--export");
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// When no input refers to `__indirect_function_table` (code that takes no
/// function addresses), wasm-ld 23 creates the table symbol for
/// `--export-table` in `resolveIndirectFunctionTable`, after
/// `createOptionalSymbols` has added the optional linker symbols, so a reactor
/// linked with `--export-table --export=__heap_base` exports `memory, go,
/// __heap_base, __indirect_function_table` (and under `--export-all` the table
/// follows `__tls_base`, before the section bounds). Bald ranks that table
/// right after the input symbols and exports `memory, go,
/// __indirect_function_table, __heap_base`. The legacy implicit-table and
/// input-referenced cases already match; this is the table the linker makes
/// only for the export.
#[test]
fn linker_made_exported_table_follows_optional_linker_symbols() {
    let Some(temp) = setup() else { return };
    let dir = temp.path();
    let object = compile(dir, "reactor", "int go(void) { return 1; }\n");
    let (reference, bald) =
        link_both(dir, &["--no-entry", "--export=go", "--export-table", "--export=__heap_base"], &[&object]);
    let expected = exports(&reference);
    assert_eq!(expected, ["memory", "go", "__heap_base", "__indirect_function_table"]);
    assert_eq!(exports(&bald), expected);
}
