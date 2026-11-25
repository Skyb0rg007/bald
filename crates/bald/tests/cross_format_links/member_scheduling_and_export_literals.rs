#![cfg(target_os = "linux")]
//! Non-ELF repair audit (round 20, second wave): matrices and fuzzing around
//! the fresh GNU PE member-scheduling, Mach-O export-literal, WebAssembly
//! runtime-libcall and resolved-export repairs, compared with the pinned
//! LLD 23 / GNU ld 2.44.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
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

/// Compiles C `source` at -O2 for wasm32 into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str) -> PathBuf {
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

fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let output = command.args(args).arg("-o").arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "{} failed: {}",
        if reference { "wasm-ld" } else { "bald" },
        String::from_utf8_lossy(&output.stderr)
    );
    output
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
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The module's export names, in section order.
fn exports(module: &Path) -> Vec<String> {
    let bytes = std::fs::read(module).unwrap();
    let mut at = 8;
    let mut exports = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at) as usize;
        let end = at + size;
        if id == 7 {
            for _ in 0..leb(&bytes, &mut at) {
                exports.push(wasm_name(&bytes, &mut at));
                at += 1;
                leb(&bytes, &mut at);
            }
        }
        at = end;
    }
    exports
}

/// Whether `wasm_allocate` returns another address than app's
/// `default_allocate` (called through `run`), when node is available.
fn lib_body_exported(module: &Path) -> Option<bool> {
    let script = "const m = new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1])));\n\
                  console.log(m.exports.wasm_allocate(0) !== m.exports.run(0));";
    let output = Command::new("node").arg("-e").arg(script).arg(module).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim() == "true")
}

/// Severity: wrong-output. Input: compiler-generated (round-20 `export_name`
/// alias fuzzing around the repair "Preserve WebAssembly runtime extraction
/// order and resolved exports"; seeds 1/57, 3/30, 3/95, 2/94 reduce here).
///
/// wasm-ld 23 names a function export after its body: when the symbol to
/// export is a `DefinedFunction` whose input function carries an explicit
/// export name, that name is used (`Writer::calculateExports`). With
/// `lib.o` defining `__attribute__((weak, export_name("wasm_allocate")))
/// default_allocate` plus a strong `allocate` alias of it, and `app.o`
/// overriding `default_allocate`, `--export=allocate` (or `--export-all`)
/// makes the reference export lib's body, through the prevailing `allocate`,
/// as `wasm_allocate` (either input order). Since the repair, bald exports
/// nothing for `allocate`: the explicit `--export` row is skipped because
/// the winner has an export name, and the export-section scan now ignores
/// the losing first alias that owns that name. The host finds neither
/// `allocate` nor `wasm_allocate`, although the user asked for the export.
/// (Before the repair bald exported `wasm_allocate` but bound it to app's
/// override.) Likely `crates/bald-wasm-gc-walk/src/lib.rs` (`renamed`
/// root-export skip vs `ExportSymbol::First` flag check).
#[test]
fn explicit_export_of_prevailing_alias_uses_the_bodys_export_name() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let lib = wasm_compile(
        dir,
        "lib",
        "__attribute__((weak, export_name(\"wasm_allocate\"))) void *default_allocate(unsigned long n) {\n\
         \x20 static char pool[1024];\n  return pool + n;\n}\n\
         void *allocate(unsigned long) __attribute__((alias(\"default_allocate\")));\n",
    );
    let app = wasm_compile(
        dir,
        "app",
        "static char arena[4096];\n\
         void *default_allocate(unsigned long n) { return arena + n; }\n\
         int run(int x) { return (int)default_allocate(x); }\n",
    );
    let mut failures = Vec::new();
    for option in ["--export=allocate", "--export-all"] {
        for inputs in [[&app, &lib], [&lib, &app]] {
            let args = [
                OsStr::new("--no-entry"),
                OsStr::new("--export=run"),
                OsStr::new(option),
                inputs[0].as_os_str(),
                inputs[1].as_os_str(),
            ];
            let reference = dir.join("ref.wasm");
            let ours = dir.join("bald.wasm");
            wasm_link(true, &args, &reference);
            wasm_link(false, &args, &ours);
            let ref_exports = exports(&reference);
            assert!(ref_exports.contains(&"wasm_allocate".to_owned()), "wasm-ld {option}: {ref_exports:?}");
            let bald_exports = exports(&ours);
            if !bald_exports.contains(&"wasm_allocate".to_owned()) {
                failures.push(format!("{option}: reference {ref_exports:?}, bald {bald_exports:?}"));
            } else if let (Some(theirs), Some(mine)) = (lib_body_exported(&reference), lib_body_exported(&ours))
                && theirs != mine
            {
                failures.push(format!("{option}: wasm_allocate is lib's body: reference {theirs}, bald {mine}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "an explicitly exported prevailing alias is exported under its body's export_name: {failures:?}"
    );
}

fn gnu_pe_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    )
}

/// Compiles MinGW C `source` into `dir/name.o`.
fn mingw_cc(dir: &Path, name: &str, source: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output =
        Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&c).arg("-o").arg(&object).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// The global symbol names of a linked image (GNU ld and bald keep the COFF
/// symbol table of an unstripped MinGW image).
fn image_symbols(image: &Path) -> Vec<String> {
    let output = Command::new("llvm-nm").arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
        .collect()
}

/// Severity: runtime. Input: compiler-generated (round-20 MinGW archive
/// resolution fuzzing around "Schedule GNU PE archive members by their
/// actual input scans"; seeds 321 and 330 reduce here).
///
/// GNU ld (`_bfd_generic_link_add_archive_symbols`, used for PE) repeats
/// its walk over one archive's map until it loads nothing more, before it
/// reads the next input: a member loaded by the scan pulls in any other
/// member of the same archive for the names it leaves undefined, whatever a
/// later input will define. With `m.o -ll o.o`, `m.o` calling
/// `f1`, `libl.a` holding `a.o` (defines `f2`, `data_a`) then `b.o`
/// (defines `f1`, calls `f2`), and the later `o.o` also defining `f2`, GNU
/// ld 2.44 loads `b.o` and then `a.o`, so `o.o`'s `f2` is a "multiple
/// definition" error; with `--allow-multiple-definition` the archive's
/// first `f2` wins (exit 11 under Wine). bald never loads `a.o`: it treats
/// `o.o`'s `f2` as already defined while `-ll` is scanned, so the plain link
/// succeeds and with `--allow-multiple-definition` the program calls `o.o`'s
/// `f2` (exit 21). The member order in `libl.a` does not matter (`b.o a.o`
/// fails the same way); the ELF GNU personality loads `a.o` (exit 11). Likely
/// `crates/bald-pe-extract-traverse` / `bald-archive-extract::member_order`
/// (later objects' definitions pre-marked `DEFINED` in the scheduled walk).
#[test]
fn gnu_pe_archive_scan_loads_a_member_for_a_name_a_later_object_defines() {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "x86_64-w64-mingw32-dlltool", "llvm-nm"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} missing");
            return;
        }
    }
    if !gnu_pe_ld().exists() {
        eprintln!("skipping: GNU ld 2.44 for x86_64-w64-mingw32 missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let status = Command::new("x86_64-w64-mingw32-dlltool")
        .current_dir(dir)
        .args(["-d", "k32.def", "-l", "libk32.a"])
        .status()
        .unwrap();
    assert!(status.success());
    mingw_cc(
        dir,
        "m",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nint f1(void);\n\
         void start(void) { ExitProcess(f1()); }\n",
    );
    mingw_cc(dir, "a", "int data_a = 1;\nint f2(void) { return 10; }\n");
    mingw_cc(dir, "b", "int f2(void);\nint f1(void) { return f2() + 1; }\n");
    mingw_cc(dir, "o", "int data_o = 2;\nint f2(void) { return 20; }\n");
    let status =
        Command::new("x86_64-w64-mingw32-ar").current_dir(dir).args(["rcs", "libl.a", "a.o", "b.o"]).status().unwrap();
    assert!(status.success());
    let link = dir.join("x86_64-w64-mingw32-ld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let mut failures = Vec::new();
    for extra in [&[][..], &["--allow-multiple-definition"][..]] {
        let mut images = Vec::new();
        for (linker, who) in [(gnu_pe_ld(), "ref"), (link.clone(), "bald")] {
            let image = dir.join(format!("{who}{}.exe", extra.len()));
            let output = Command::new(linker)
                .env("BALD_CACHE", "0")
                .current_dir(dir)
                .args(["-e", "start", "-L.", "m.o", "-ll", "o.o", "-lk32"])
                .args(extra)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            images.push((output, image));
        }
        let [(ref_out, ref_image), (bald_out, bald_image)] = <[_; 2]>::try_from(images).unwrap();
        if extra.is_empty() {
            assert!(
                !ref_out.status.success(),
                "GNU ld 2.44 reports the archive's and o.o's f2 as a multiple definition"
            );
            if bald_out.status.success() {
                failures.push("plain link: bald links although libl.a(a.o) and o.o both define f2".to_owned());
            }
            continue;
        }
        assert!(ref_out.status.success(), "GNU ld: {}", String::from_utf8_lossy(&ref_out.stderr));
        assert!(bald_out.status.success(), "bald: {}", String::from_utf8_lossy(&bald_out.stderr));
        assert!(image_symbols(&ref_image).contains(&"data_a".to_owned()), "GNU ld loads libl.a(a.o)");
        if !image_symbols(&bald_image).contains(&"data_a".to_owned()) {
            failures
                .push("--allow-multiple-definition: bald never loads libl.a(a.o), so o.o's f2 is called".to_owned());
        }
    }
    assert!(
        failures.is_empty(),
        "a member loaded during -ll's scan pulls in libl.a(a.o) before o.o is read: {failures:?}"
    );
}

/// Severity: rejection. Input: compiler-generated (round-20 MinGW archive
/// resolution fuzzing around "Schedule GNU PE archive members by their
/// actual input scans"; seeds 1382 and 1064 reduce here).
///
/// GNU ld loads, during one archive's scan, every member that defines a
/// name still undefined, repeating the archive map walk until nothing more
/// loads; a member pulled in by another member counts even when it precedes
/// it in the archive. With `m.o -ll1 o.o`, `m.o` calling `f3`, `libl1.a`
/// holding `a.o` (defines `f4`) then `b.o` (defines `f3`, calls `f4`), and
/// the later `o.o` also calling `f4`, GNU ld 2.44 loads `b.o` and then `a.o`
/// and links (exit 11 under Wine). bald dates `f4`'s reference by the
/// command-line object `o.o` rather than by the member `b.o` that loaded
/// at `-ll1`, finds no eligible provider in `libl1.a`, and fails with
/// "undefined symbol `f4`"; with `-lzz` (another `f4`) after `o.o` it links
/// and calls the wrong definition (exit 31), also with `-ll1` in a group.
/// Without `o.o`'s reference, or with `o.o` before `-ll1`, bald matches;
/// the member order in `libl1.a` does not matter (`b.o a.o` fails alike).
/// Unlike `gnu_pe_archive_scan_loads_a_member_for_a_name_a_later_object_defines`
/// no later object defines the name. Likely `crates/bald-pe-extract-traverse/src/gnu.rs`
/// (`Providers::arrival`/`initial` precomputing each name's provider from
/// command-line references only).
#[test]
fn gnu_pe_archive_scan_loads_a_member_for_a_name_a_later_object_references() {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "x86_64-w64-mingw32-dlltool", "llvm-nm"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} missing");
            return;
        }
    }
    if !gnu_pe_ld().exists() {
        eprintln!("skipping: GNU ld 2.44 for x86_64-w64-mingw32 missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let status = Command::new("x86_64-w64-mingw32-dlltool")
        .current_dir(dir)
        .args(["-d", "k32.def", "-l", "libk32.a"])
        .status()
        .unwrap();
    assert!(status.success());
    mingw_cc(
        dir,
        "m",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nint f3(void);\n\
         void start(void) { ExitProcess(f3()); }\n",
    );
    mingw_cc(dir, "a", "int data_a = 1;\nint f4(void) { return 10; }\n");
    mingw_cc(dir, "b", "int f4(void);\nint f3(void) { return f4() + 1; }\n");
    mingw_cc(dir, "o", "int f4(void);\nint use(void) { return f4(); }\n");
    mingw_cc(dir, "z", "int data_z = 1;\nint f4(void) { return 30; }\n");
    for (archive, member) in [("libl1.a", &["a.o", "b.o"][..]), ("libzz.a", &["z.o"][..])] {
        let status = Command::new("x86_64-w64-mingw32-ar")
            .current_dir(dir)
            .arg("rcs")
            .arg(archive)
            .args(member)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let link = dir.join("x86_64-w64-mingw32-ld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let mut failures = Vec::new();
    for (index, inputs) in [
        &["-ll1", "o.o"][..],
        &["-ll1", "o.o", "-lzz"][..],
        &["--start-group", "-ll1", "--end-group", "o.o", "-lzz"][..],
    ]
    .into_iter()
    .enumerate()
    {
        let mut images = Vec::new();
        for (linker, who) in [(gnu_pe_ld(), "ref"), (link.clone(), "bald")] {
            let image = dir.join(format!("{who}{index}.exe"));
            let output = Command::new(linker)
                .env("BALD_CACHE", "0")
                .current_dir(dir)
                .args(["-e", "start", "-L.", "m.o"])
                .args(inputs)
                .arg("-lk32")
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            images.push((output, image));
        }
        let [(ref_out, ref_image), (bald_out, bald_image)] = <[_; 2]>::try_from(images).unwrap();
        assert!(ref_out.status.success(), "GNU ld {inputs:?}: {}", String::from_utf8_lossy(&ref_out.stderr));
        assert!(image_symbols(&ref_image).contains(&"data_a".to_owned()), "GNU ld {inputs:?} loads libl1.a(a.o)");
        if !bald_out.status.success() {
            failures.push(format!("{inputs:?}: bald rejects: {}", String::from_utf8_lossy(&bald_out.stderr).trim()));
        } else if !image_symbols(&bald_image).contains(&"data_a".to_owned()) {
            failures.push(format!("{inputs:?}: bald links another f4 instead of libl1.a(a.o)'s"));
        }
    }
    assert!(
        failures.is_empty(),
        "b.o, loaded at -ll1, pulls in libl1.a(a.o) although the later o.o also calls f4: {failures:?}"
    );
}
